from __future__ import annotations

import json
import os
import struct
import subprocess
import threading
import time
import unittest
from collections.abc import Callable
from typing import Any

from wobbegong_linux_spike.core_session import (
    COMMUNITY_TITLE,
    CONTRIBUTION_EXPLANATIONS,
    MAX_FRAME_BYTES,
    PROTOCOL_ID,
    PROTOCOL_MAJOR,
    PROTOCOL_MINOR,
    RECOVERY_WARNING,
    ROOM_SELECTORS,
    ROOM_TITLES,
    TIMELINE_LABELS,
    CoreSessionError,
    StdioCoreSession,
    _strict_loads,
)
from wobbegong_linux_spike.model import ContributionResource, RoomSelector, SearchTerm


STATUS = {
    "experimental_linux_spike": True,
    "local_only": True,
    "network_io_available": False,
    "platform_supported": False,
    "stable_projection": False,
}


def _read_exact(stream: Any, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = stream.read(size - len(result))
        if not chunk:
            raise EOFError
        result.extend(chunk)
    return bytes(result)


def _frame(value: dict[str, Any]) -> bytes:
    payload = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return struct.pack(">I", len(payload)) + payload


def _success(request: dict[str, Any], result: Any) -> dict[str, Any]:
    return {
        "ok": True,
        "protocol": PROTOCOL_ID,
        "request_id": request["request_id"],
        "result": result,
        "version": {"major": PROTOCOL_MAJOR, "minor": PROTOCOL_MINOR},
    }


def _error(request: dict[str, Any], error: dict[str, Any]) -> dict[str, Any]:
    return {
        "error": error,
        "ok": False,
        "protocol": PROTOCOL_ID,
        "request_id": request["request_id"],
        "version": {"major": PROTOCOL_MAJOR, "minor": PROTOCOL_MINOR},
    }


def _profile(lock_state: str, approval: str) -> dict[str, Any]:
    return {
        "approval": approval,
        "lock_state": lock_state,
        "recovery_warning": RECOVERY_WARNING,
    }


def _locked_snapshot(approval: str = "pending") -> dict[str, Any]:
    return {"profile": _profile("locked", approval), "status": STATUS}


def _unlocked_snapshot() -> dict[str, Any]:
    kinds = (
        ("status", "Synthetic local status row"),
        ("attachment", "Synthetic attachment metadata row"),
        ("retry_notice", "Synthetic retry-path announcement row"),
    )
    return {
        "community_title": COMMUNITY_TITLE,
        "contributions": [
            {
                "enabled": False,
                "explanation": CONTRIBUTION_EXPLANATIONS[resource],
                "resource": resource.value,
            }
            for resource in ContributionResource
        ],
        "profile": _profile("unlocked", "approved"),
        "rooms": [
            {"title": title, "unread_count": (5, 2, 0)[index]}
            for index, title in enumerate(ROOM_TITLES)
        ],
        "status": STATUS,
        "timeline": [
            {"accessible_label": label, "kind": kind, "ordinal": ordinal}
            for ordinal, (kind, label) in enumerate(kinds)
        ],
        "timeline_total": 10_000,
    }


def _timeline_item(ordinal: int) -> dict[str, Any]:
    kinds = ("status", "attachment", "retry_notice")
    kind = kinds[ordinal % len(kinds)]
    return {
        "accessible_label": TIMELINE_LABELS[kind],
        "kind": kind,
        "ordinal": ordinal,
    }


def _selected_room(
    selector: RoomSelector = RoomSelector.GENERAL,
    unread_count: int = 5,
) -> dict[str, Any]:
    index = tuple(RoomSelector).index(selector)
    return {
        "selected_room": {
            "selector": selector.value,
            "title": ROOM_TITLES[index],
            "unread_count": unread_count,
        }
    }


def _timeline_page(start: int, count: int) -> dict[str, Any]:
    end = min(start + count, 10_000)
    return {
        "page": {
            "has_more": end < 10_000,
            "items": [_timeline_item(ordinal) for ordinal in range(start, end)],
            "next_start": end,
            "total_items": 10_000,
        }
    }


def _search_results(term: SearchTerm, maximum_results: int) -> dict[str, Any]:
    first = tuple(SearchTerm).index(term)
    return {
        "search": {
            "items": [
                _timeline_item(first + (3 * index))
                for index in range(maximum_results)
            ],
            "truncated": True,
        }
    }


def _unread_state(counts: tuple[int, int, int] = (0, 2, 0)) -> dict[str, Any]:
    return {
        "unread": {
            "rooms": [
                {"selector": selector.value, "unread_count": counts[index]}
                for index, selector in enumerate(ROOM_SELECTORS)
            ],
            "total_unread": sum(counts),
        }
    }


def _lifecycle_response(request: dict[str, Any]) -> dict[str, Any] | None:
    operation = request["operation"]
    if operation == "create_profile":
        return _success(request, _locked_snapshot())
    if operation == "approve_second_device":
        return _success(request, _locked_snapshot("approved"))
    if operation == "unlock_profile":
        return _success(request, _unlocked_snapshot())
    return None


def _unlock_session(session: StdioCoreSession) -> None:
    session.create_profile()
    session.approve_second_device()
    session.unlock_profile()


class _ScriptedProcess:
    def __init__(self, handler: Callable[[dict[str, Any]], bytes | dict[str, Any] | None]):
        request_read, session_write = os.pipe()
        session_read, response_write = os.pipe()
        self.stdin = os.fdopen(session_write, "wb", buffering=0)
        self.stdout = os.fdopen(session_read, "rb", buffering=0)
        self._request = os.fdopen(request_read, "rb", buffering=0)
        self._response = os.fdopen(response_write, "wb", buffering=0)
        self._handler = handler
        self._stop = threading.Event()
        self._returncode: int | None = None
        self.terminated = False
        self.killed = False
        self.requests: list[dict[str, Any]] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        try:
            while not self._stop.is_set():
                header = _read_exact(self._request, 4)
                (length,) = struct.unpack(">I", header)
                payload = _read_exact(self._request, length)
                request = json.loads(payload)
                self.requests.append(request)
                response = self._handler(request)
                if response is None:
                    self._stop.wait(5)
                    continue
                encoded = response if isinstance(response, bytes) else _frame(response)
                self._response.write(encoded)
        except (EOFError, OSError, ValueError):
            pass
        finally:
            for stream in (self._request, self._response):
                try:
                    stream.close()
                except OSError:
                    pass
            if self._returncode is None:
                self._returncode = 0

    def poll(self) -> int | None:
        return self._returncode

    def terminate(self) -> None:
        self.terminated = True
        self._returncode = -15
        self._stop.set()

    def kill(self) -> None:
        self.killed = True
        self._returncode = -9
        self._stop.set()

    def wait(self, timeout: float | None = None) -> int:
        self._thread.join(timeout)
        if self._thread.is_alive():
            raise subprocess.TimeoutExpired("fake-core", timeout)
        return 0 if self._returncode is None else self._returncode


class _Factory:
    def __init__(self, handler: Callable[[dict[str, Any]], bytes | dict[str, Any] | None]):
        self.handler = handler
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.process: _ScriptedProcess | None = None

    def __call__(self, *arguments: Any, **keywords: Any) -> _ScriptedProcess:
        self.calls.append((arguments, keywords))
        self.process = _ScriptedProcess(self.handler)
        return self.process


class StrictProtocolTests(unittest.TestCase):
    def _session(
        self,
        handler: Callable[[dict[str, Any]], bytes | dict[str, Any] | None],
        *,
        timeout: float = 0.3,
    ) -> tuple[StdioCoreSession, _Factory]:
        factory = _Factory(handler)
        session = StdioCoreSession(
            "/opt/wobbegong/test-core-host",
            call_timeout_seconds=timeout,
            _popen_factory=factory,
        )
        return session, factory

    def _assert_process_stopped(self, process: _ScriptedProcess) -> None:
        """Accept either explicit signaling or clean EOF-driven child exit."""

        process.wait(timeout=1.0)
        self.assertIsNotNone(process.poll())

    def test_spawn_is_absolute_shell_free_minimal_and_close_fds(self) -> None:
        session, factory = self._session(
            lambda request: _success(request, {"status": STATUS})
        )
        try:
            self.assertTrue(session.service_status().local_only)
            arguments, keywords = factory.calls[0]
            self.assertEqual(
                arguments[0],
                ["/opt/wobbegong/test-core-host", "--stdio-protocol-v2"],
            )
            self.assertIs(keywords["shell"], False)
            self.assertIs(keywords["close_fds"], True)
            self.assertIs(keywords["start_new_session"], True)
            self.assertEqual(keywords["cwd"], "/")
            self.assertEqual(
                keywords["env"], {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
            )
        finally:
            session.close()

    def test_relative_core_host_is_rejected_before_spawn(self) -> None:
        factory = _Factory(lambda _request: None)
        with self.assertRaisesRegex(CoreSessionError, "absolute path"):
            StdioCoreSession("relative/core", _popen_factory=factory)
        self.assertEqual(factory.calls, [])

    def test_request_ids_are_monotonic_and_envelope_is_exact(self) -> None:
        session, factory = self._session(
            lambda request: _success(request, {"status": STATUS})
        )
        try:
            session.service_status()
            session.service_status()
            process = factory.process
            self.assertIsNotNone(process)
            deadline = time.monotonic() + 1
            while len(process.requests) < 2 and time.monotonic() < deadline:
                time.sleep(0.001)
            self.assertEqual([item["request_id"] for item in process.requests], [1, 2])
            self.assertEqual(
                set(process.requests[0]),
                {"arguments", "operation", "protocol", "request_id", "version"},
            )
            self.assertEqual(process.requests[0]["protocol"], PROTOCOL_ID)
            self.assertEqual(
                process.requests[0]["version"],
                {"major": PROTOCOL_MAJOR, "minor": PROTOCOL_MINOR},
            )
        finally:
            session.close()

    def test_locked_and_unlocked_snapshots_are_strictly_decoded(self) -> None:
        def handler(request: dict[str, Any]) -> dict[str, Any]:
            if request["operation"] == "create_profile":
                return _success(request, _locked_snapshot())
            return _success(request, _unlocked_snapshot())

        session, _factory = self._session(handler)
        try:
            locked = session.create_profile()
            self.assertTrue(locked.profile.locked)
            self.assertEqual(locked.rooms, ())
            unlocked = session.unlock_profile()
            self.assertEqual(len(unlocked.rooms), 3)
            self.assertEqual(len(unlocked.contributions), 3)
        finally:
            session.close()

    def test_v2_room_page_search_and_unread_requests_and_projections_are_exact(self) -> None:
        def handler(request: dict[str, Any]) -> dict[str, Any]:
            operation = request["operation"]
            lifecycle = _lifecycle_response(request)
            if lifecycle is not None:
                return lifecycle
            if operation == "select_room":
                return _success(request, _selected_room())
            if operation == "timeline_page":
                return _success(
                    request,
                    _timeline_page(
                        request["arguments"]["start"],
                        request["arguments"]["count"],
                    ),
                )
            if operation == "search_room":
                return _success(
                    request,
                    _search_results(
                        SearchTerm(request["arguments"]["term"]),
                        request["arguments"]["maximum_results"],
                    ),
                )
            if operation == "mark_room_read":
                return _success(request, _unread_state())
            raise AssertionError("unexpected operation")

        session, factory = self._session(handler)
        try:
            _unlock_session(session)
            selected = session.select_room(RoomSelector.GENERAL)
            self.assertIs(selected.selector, RoomSelector.GENERAL)
            self.assertEqual(selected.unread_count, 5)

            first = session.timeline_page(0, 64)
            self.assertTrue(first.has_more)
            self.assertEqual(first.next_start, 64)
            self.assertEqual(len(first.items), 64)
            self.assertEqual((first.items[0].ordinal, first.items[-1].ordinal), (0, 63))

            second = session.timeline_page(64, 64)
            self.assertEqual(second.next_start, 128)
            self.assertEqual(
                (second.items[0].ordinal, second.items[-1].ordinal), (64, 127)
            )

            terminal = session.timeline_page(9_999, 64)
            self.assertFalse(terminal.has_more)
            self.assertEqual(terminal.next_start, 10_000)
            self.assertEqual(len(terminal.items), 1)
            self.assertEqual(terminal.items[0].ordinal, 9_999)

            search = session.search_room(SearchTerm.ATTACHMENT, 20)
            self.assertTrue(search.truncated)
            self.assertEqual(len(search.items), 20)
            self.assertEqual((search.items[0].ordinal, search.items[-1].ordinal), (1, 58))
            self.assertTrue(all(item.kind == "attachment" for item in search.items))

            unread = session.mark_room_read()
            self.assertEqual(tuple(room.unread_count for room in unread.rooms), (0, 2, 0))
            self.assertEqual(unread.total_unread, 2)

            self.assertEqual(
                [
                    (item["operation"], item["arguments"])
                    for item in factory.process.requests
                    if item["operation"]
                    in {
                        "select_room",
                        "timeline_page",
                        "search_room",
                        "mark_room_read",
                    }
                ],
                [
                    ("select_room", {"room": "synthetic-general"}),
                    ("timeline_page", {"start": 0, "count": 64}),
                    ("timeline_page", {"start": 64, "count": 64}),
                    ("timeline_page", {"start": 9_999, "count": 64}),
                    (
                        "search_room",
                        {"term": "attachment", "maximum_results": 20},
                    ),
                    ("mark_room_read", {}),
                ],
            )
        finally:
            session.close()

    def test_v2_all_closed_room_selectors_and_search_terms_are_projected(self) -> None:
        def handler(request: dict[str, Any]) -> dict[str, Any]:
            lifecycle = _lifecycle_response(request)
            if lifecycle is not None:
                return lifecycle
            if request["operation"] == "select_room":
                selector = RoomSelector(request["arguments"]["room"])
                index = tuple(RoomSelector).index(selector)
                return _success(
                    request,
                    _selected_room(selector, (5, 2, 0)[index]),
                )
            if request["operation"] == "search_room":
                return _success(
                    request,
                    _search_results(SearchTerm(request["arguments"]["term"]), 1),
                )
            raise AssertionError("unexpected operation")

        session, _factory = self._session(handler)
        try:
            _unlock_session(session)
            for selector, title, unread_count in zip(
                RoomSelector, ROOM_TITLES, (5, 2, 0), strict=True
            ):
                selected = session.select_room(selector)
                self.assertEqual(
                    (selected.selector, selected.title, selected.unread_count),
                    (selector, title, unread_count),
                )
            for term, expected_ordinal in zip(SearchTerm, (0, 1, 2), strict=True):
                search = session.search_room(term, 1)
                self.assertEqual(len(search.items), 1)
                self.assertEqual(search.items[0].ordinal, expected_ordinal)
        finally:
            session.close()

    def test_v2_profile_locked_after_lock_is_exact_nonterminal_and_content_free(self) -> None:
        unlock_count = 0

        def handler(request: dict[str, Any]) -> dict[str, Any]:
            nonlocal unlock_count
            operation = request["operation"]
            if operation == "unlock_profile":
                unlock_count += 1
                return _success(request, _unlocked_snapshot())
            lifecycle = _lifecycle_response(request)
            if lifecycle is not None:
                return lifecycle
            if operation == "select_room":
                selector = RoomSelector(request["arguments"]["room"])
                index = tuple(RoomSelector).index(selector)
                return _success(
                    request,
                    _selected_room(selector, (5, 2, 0)[index]),
                )
            if operation == "lock_profile":
                return _success(request, _locked_snapshot("approved"))
            if operation == "timeline_page":
                if unlock_count > 1:
                    return _success(
                        request,
                        _timeline_page(
                            request["arguments"]["start"],
                            request["arguments"]["count"],
                        ),
                    )
                return _error(request, {"code": "ProfileLocked"})
            if operation == "get_status":
                return _success(request, {"status": STATUS})
            raise AssertionError("unexpected operation")

        session, factory = self._session(handler)
        try:
            _unlock_session(session)
            session.select_room(RoomSelector.GENERAL)
            locked = session.lock_profile()
            self.assertTrue(locked.profile.locked)
            with self.assertRaises(CoreSessionError) as raised:
                session.timeline_page(0, 64)
            self.assertEqual(raised.exception.code, "ProfileLocked")
            self.assertFalse(session._closed)
            self.assertTrue(session.service_status().local_only)

            reunlocked = session.unlock_profile()
            self.assertFalse(reunlocked.profile.locked)
            self.assertIsNone(session._selected_room)
            process = factory.process
            self.assertIsNotNone(process)
            request_count = len(process.requests)
            with self.assertRaises(CoreSessionError) as raised:
                session.timeline_page(0, 64)
            self.assertEqual(raised.exception.code, "RoomSelectionRequired")
            self.assertEqual(len(process.requests), request_count)
            self.assertFalse(session._closed)

            session.select_room(RoomSelector.ACCESSIBILITY)
            fresh_page = session.timeline_page(0, 64)
            self.assertEqual(
                (fresh_page.items[0].ordinal, fresh_page.next_start),
                (0, 64),
            )
        finally:
            session.close()

    def test_v2_browsing_success_outside_unlocked_state_is_terminal(self) -> None:
        session, factory = self._session(
            lambda request: _success(request, _selected_room())
        )
        with self.assertRaises(CoreSessionError) as raised:
            session.select_room(RoomSelector.GENERAL)
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_process_stopped(factory.process)

    def test_v2_selection_required_is_nonterminal_only_without_retained_selection(self) -> None:
        def handler(request: dict[str, Any]) -> dict[str, Any]:
            lifecycle = _lifecycle_response(request)
            if lifecycle is not None:
                return lifecycle
            if request["operation"] == "select_room":
                return _success(request, _selected_room())
            if request["operation"] == "timeline_page":
                return _error(request, {"code": "RoomSelectionRequired"})
            raise AssertionError("unexpected operation")

        no_selection, _factory = self._session(handler)
        try:
            _unlock_session(no_selection)
            with self.assertRaises(CoreSessionError) as raised:
                no_selection.timeline_page(0, 64)
            self.assertEqual(raised.exception.code, "RoomSelectionRequired")
            self.assertFalse(no_selection._closed)
        finally:
            no_selection.close()

        retained, retained_factory = self._session(handler)
        _unlock_session(retained)
        retained.select_room(RoomSelector.GENERAL)
        with self.assertRaises(CoreSessionError) as raised:
            retained.timeline_page(0, 64)
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(retained._closed)
        self._assert_process_stopped(retained_factory.process)

    def test_v2_local_arguments_are_closed_bounded_and_type_exact(self) -> None:
        session, factory = self._session(lambda _request: None)
        hostile_calls = (
            lambda: session.select_room("synthetic-general"),
            lambda: session.timeline_page(True, 1),
            lambda: session.timeline_page(0, False),
            lambda: session.timeline_page(0, 0),
            lambda: session.timeline_page(0, 65),
            lambda: session.timeline_page(10_000, 1),
            lambda: session.search_room("status", 1),
            lambda: session.search_room(SearchTerm.STATUS, True),
            lambda: session.search_room(SearchTerm.STATUS, 0),
            lambda: session.search_room(SearchTerm.STATUS, 21),
            lambda: session.verify_contribution_disabled("storage"),
        )
        try:
            for call in hostile_calls:
                with self.subTest(call=call):
                    with self.assertRaises(CoreSessionError) as raised:
                        call()
                    self.assertEqual(raised.exception.code, "InvalidArgument")
            self.assertEqual(factory.process.requests, [])
            self.assertFalse(session._closed)
        finally:
            session.close()

    def test_v2_projection_drift_is_terminal(self) -> None:
        cases: list[
            tuple[
                str,
                Callable[[dict[str, Any]], dict[str, Any]],
                Callable[[StdioCoreSession], Any],
            ]
        ] = []

        def add_case(
            operation: str,
            result: dict[str, Any],
            call: Callable[[StdioCoreSession], Any],
        ) -> None:
            cases.append(
                (
                    operation,
                    lambda request, malformed=result: _success(request, malformed),
                    call,
                )
            )

        wrong_selected = _selected_room()
        wrong_selected["selected_room"]["selector"] = "synthetic-diagnostics"
        add_case(
            "select_room",
            wrong_selected,
            lambda session: session.select_room(RoomSelector.GENERAL),
        )
        type_confused_selected = _selected_room()
        type_confused_selected["selected_room"]["unread_count"] = True
        add_case(
            "select_room",
            type_confused_selected,
            lambda session: session.select_room(RoomSelector.GENERAL),
        )

        wrong_page = _timeline_page(0, 64)
        wrong_page["page"]["next_start"] = 63
        add_case(
            "timeline_page",
            wrong_page,
            lambda session: session.timeline_page(0, 64),
        )
        type_confused_page = _timeline_page(0, 64)
        type_confused_page["page"]["has_more"] = 1
        add_case(
            "timeline_page",
            type_confused_page,
            lambda session: session.timeline_page(0, 64),
        )

        wrong_search = _search_results(SearchTerm.ATTACHMENT, 20)
        wrong_search["search"]["items"][1] = _timeline_item(7)
        add_case(
            "search_room",
            wrong_search,
            lambda session: session.search_room(SearchTerm.ATTACHMENT, 20),
        )
        type_confused_search = _search_results(SearchTerm.ATTACHMENT, 20)
        type_confused_search["search"]["truncated"] = 1
        add_case(
            "search_room",
            type_confused_search,
            lambda session: session.search_room(SearchTerm.ATTACHMENT, 20),
        )

        wrong_unread = _unread_state()
        wrong_unread["unread"]["total_unread"] = 3
        add_case("mark_room_read", wrong_unread, lambda session: session.mark_room_read())
        type_confused_unread = _unread_state()
        type_confused_unread["unread"]["rooms"][0]["unread_count"] = False
        add_case(
            "mark_room_read",
            type_confused_unread,
            lambda session: session.mark_room_read(),
        )

        for operation, handler, call in cases:
            with self.subTest(operation=operation):
                def routed(request: dict[str, Any]) -> dict[str, Any]:
                    lifecycle = _lifecycle_response(request)
                    if lifecycle is not None:
                        return lifecycle
                    if request["operation"] == "select_room" and operation != "select_room":
                        return _success(request, _selected_room())
                    return handler(request)

                session, factory = self._session(routed)
                _unlock_session(session)
                if operation != "select_room":
                    session.select_room(RoomSelector.GENERAL)
                with self.assertRaises(CoreSessionError) as raised:
                    call(session)
                self.assertEqual(raised.exception.code, "ProtocolViolation")
                self.assertTrue(session._closed)
                self._assert_process_stopped(factory.process)

    def test_operation_state_mismatch_is_terminal(self) -> None:
        session, factory = self._session(
            lambda request: _success(request, _unlocked_snapshot())
        )
        with self.assertRaises(CoreSessionError) as raised:
            session.create_profile()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_process_stopped(factory.process)

    def test_error_codes_are_scoped_to_the_requested_operation(self) -> None:
        session, factory = self._session(
            lambda request: _error(request, {"code": "AlreadyLocked"})
        )
        with self.assertRaises(CoreSessionError) as raised:
            session.service_status()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_process_stopped(factory.process)

    def test_noncanonical_timeline_total_is_terminal(self) -> None:
        def handler(request: dict[str, Any]) -> dict[str, Any]:
            snapshot = _unlocked_snapshot()
            snapshot["timeline_total"] = 9_999
            return _success(request, snapshot)

        session, factory = self._session(handler)
        with self.assertRaises(CoreSessionError) as raised:
            session.unlock_profile()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_process_stopped(factory.process)

    def test_noncanonical_room_unread_count_is_terminal(self) -> None:
        def handler(request: dict[str, Any]) -> dict[str, Any]:
            snapshot = _unlocked_snapshot()
            snapshot["rooms"][0]["unread_count"] = 9_999
            return _success(request, snapshot)

        session, factory = self._session(handler)
        with self.assertRaises(CoreSessionError) as raised:
            session.unlock_profile()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_process_stopped(factory.process)

    def test_noncanonical_timeline_kind_for_ordinal_is_terminal(self) -> None:
        def handler(request: dict[str, Any]) -> dict[str, Any]:
            snapshot = _unlocked_snapshot()
            snapshot["timeline"][0] = {
                "accessible_label": "Synthetic attachment metadata row",
                "kind": "attachment",
                "ordinal": 0,
            }
            return _success(request, snapshot)

        session, factory = self._session(handler)
        with self.assertRaises(CoreSessionError) as raised:
            session.unlock_profile()
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(session._closed)
        self._assert_process_stopped(factory.process)

    def test_moratorium_error_is_accepted_but_success_is_terminal(self) -> None:
        session, factory = self._session(
            lambda request: _error(
                request, {"code": "MoratoriumActive", "moratorium": "both"}
            )
        )
        try:
            with self.assertRaises(CoreSessionError) as raised:
                session.verify_contribution_disabled(ContributionResource.STORAGE)
            self.assertEqual(raised.exception.code, "MoratoriumActive")
            self.assertFalse(session._closed)
        finally:
            session.close()

        unsafe, unsafe_factory = self._session(
            lambda request: _success(request, {})
        )
        with self.assertRaises(CoreSessionError) as raised:
            unsafe.verify_contribution_disabled(ContributionResource.COMPUTE)
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(unsafe._closed)
        self._assert_process_stopped(unsafe_factory.process)

        wrong_error, wrong_factory = self._session(
            lambda request: _error(request, {"code": "AlreadyLocked"})
        )
        with self.assertRaises(CoreSessionError) as raised:
            wrong_error.verify_contribution_disabled(ContributionResource.BANDWIDTH)
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertTrue(wrong_error._closed)
        self._assert_process_stopped(wrong_factory.process)

    def test_wrong_id_unknown_key_and_oversized_length_are_terminal(self) -> None:
        def wrong_id(request: dict[str, Any]) -> dict[str, Any]:
            response = _success(request, {"status": STATUS})
            response["request_id"] += 1
            return response

        def old_v1_version(request: dict[str, Any]) -> dict[str, Any]:
            response = _success(request, {"status": STATUS})
            response["version"] = {"major": 1, "minor": 0}
            return response

        def old_v1_protocol(request: dict[str, Any]) -> dict[str, Any]:
            response = _success(request, {"status": STATUS})
            response["protocol"] = "org.wobbegong.client-core-stdio/v1"
            return response

        for handler in (
            wrong_id,
            old_v1_version,
            old_v1_protocol,
            lambda request: {
                **_success(request, {"status": STATUS}),
                "unexpected": True,
            },
            lambda _request: struct.pack(">I", MAX_FRAME_BYTES + 1),
        ):
            with self.subTest(handler=handler):
                session, factory = self._session(handler)
                with self.assertRaises(CoreSessionError) as raised:
                    session.service_status()
                self.assertEqual(raised.exception.code, "ProtocolViolation")
                self.assertTrue(session._closed)
                self._assert_process_stopped(factory.process)

    def test_timeout_is_terminal_and_privacy_safe(self) -> None:
        session, factory = self._session(lambda _request: None, timeout=0.02)
        with self.assertRaises(CoreSessionError) as raised:
            session.service_status()
        self.assertEqual(raised.exception.code, "CoreTimeout")
        self.assertNotIn("request", raised.exception.safe_message.lower())
        self.assertTrue(session._closed)
        self._assert_process_stopped(factory.process)

    def test_duplicate_depth_string_collection_numbers_and_null_reject(self) -> None:
        hostile_payloads = [
            b'{"ok":true,"ok":false}',
            json.dumps({"value": "x" * 4_097}).encode(),
            json.dumps({"value": list(range(129))}).encode(),
            json.dumps({"value": None}).encode(),
            b'{"value":1.5}',
            b'{"value":-1}',
        ]
        nested: Any = True
        for _ in range(10):
            nested = {"value": nested}
        hostile_payloads.append(json.dumps(nested).encode())
        for payload in hostile_payloads:
            with self.subTest(payload=payload[:40]):
                with self.assertRaises(CoreSessionError) as raised:
                    _strict_loads(payload)
                self.assertEqual(raised.exception.code, "ProtocolViolation")

    def test_extreme_nesting_is_wrapped_as_privacy_safe_protocol_error(self) -> None:
        payload = (b'{"value":' * 1_000) + b"true" + (b"}" * 1_000)
        with self.assertRaises(CoreSessionError) as raised:
            _strict_loads(payload)
        self.assertEqual(raised.exception.code, "ProtocolViolation")
        self.assertEqual(raised.exception.safe_message, "The core response was malformed.")

    def test_container_valued_closed_fields_are_terminal_protocol_errors(self) -> None:
        def invalid_profile(request: dict[str, Any]) -> dict[str, Any]:
            snapshot = _locked_snapshot()
            snapshot["profile"]["lock_state"] = []
            return _success(request, snapshot)

        def invalid_timeline(request: dict[str, Any]) -> dict[str, Any]:
            snapshot = _unlocked_snapshot()
            snapshot["timeline"][0]["kind"] = []
            return _success(request, snapshot)

        def invalid_error(request: dict[str, Any]) -> dict[str, Any]:
            return _error(request, {"code": []})

        cases = (
            (invalid_profile, "create_profile"),
            (invalid_timeline, "unlock_profile"),
            (invalid_error, "service_status"),
        )
        for handler, method_name in cases:
            with self.subTest(method=method_name):
                session, factory = self._session(handler)
                with self.assertRaises(CoreSessionError) as raised:
                    getattr(session, method_name)()
                self.assertEqual(raised.exception.code, "ProtocolViolation")
                self.assertEqual(
                    raised.exception.safe_message,
                    "The core response was malformed.",
                )
                self.assertTrue(session._closed)
                self._assert_process_stopped(factory.process)

    def test_concurrent_call_is_rejected_instead_of_queued(self) -> None:
        session, _factory = self._session(lambda _request: None, timeout=0.2)
        first_error: list[CoreSessionError] = []

        def first_call() -> None:
            try:
                session.service_status()
            except CoreSessionError as error:
                first_error.append(error)

        worker = threading.Thread(target=first_call)
        worker.start()
        deadline = time.monotonic() + 1
        while not session._call_lock.locked() and time.monotonic() < deadline:
            time.sleep(0.001)
        with self.assertRaises(CoreSessionError) as raised:
            session.service_status()
        self.assertEqual(raised.exception.code, "SessionBusy")
        session.close()
        worker.join(1)
        self.assertTrue(first_error)
        self.assertIn(
            first_error[0].code,
            {"CoreTimeout", "CoreUnavailable", "SessionClosed"},
        )


if __name__ == "__main__":
    unittest.main()
