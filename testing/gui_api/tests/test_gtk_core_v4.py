"""Bounded, display-independent tests of the source-only v4 GTK adapter."""

from __future__ import annotations

import copy
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SPIKE = ROOT / "clients/linux-gtk4-spike"
if str(SPIKE) not in sys.path:
    sys.path.insert(0, str(SPIKE))

# Load only the existing pipe fake under a private name. In particular, do not
# resolve the ambiguous top-level package named ``tests`` during GUI discovery.
_spec = importlib.util.spec_from_file_location(
    "_wobbegong_gui_v4_protocol_fixture", SPIKE / "tests/test_protocol.py"
)
assert _spec is not None and _spec.loader is not None
_fixture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fixture)

from testing.gui_api.gtk_core_v4 import V4StdioCoreSession
from wobbegong_linux_spike.core_session import CoreSessionError
from wobbegong_linux_spike.core_session_v3 import V3StdioCoreSession
from wobbegong_linux_spike.model import ContributionResource, RoomSelector, SearchTerm
from wobbegong_linux_spike.model_v3 import (
    AsyncFailureCode,
    AttachmentStatus,
    ComposerTemplate,
    SyntheticAttachmentKind,
    SyntheticCompletion,
)


_INVALIDATING = frozenset({
    "unlock_profile", "lock_profile", "select_room", "start_attachment",
    "advance_attachment", "cancel_attachment", "retry_attachment", "invalidate_views",
})
_IMAGE = "synthetic-image-metadata"
_DOCUMENT = "synthetic-document-metadata"


def _metadata(kind: str, state: dict) -> dict:
    if kind == _IMAGE:
        name, media, size = "synthetic-image-metadata.bin", "image", 32768
    elif kind == _DOCUMENT:
        name, media, size = "synthetic-document-metadata.bin", "document", 65536
    else:
        raise AssertionError("fixture kind is outside the fixed set")
    return {"kind": kind, "display_name": name, "media_type": media,
            "declared_size_bytes": size, "state": copy.deepcopy(state)}


class _Oracle:
    """Independent fixed transcript model; never imports adapter validators."""

    def __init__(self) -> None:
        self.next_id = 1
        self.generation = 1
        self.created = False
        self.approved = False
        self.locked = True
        self.room = None
        self.unread = [5, 2, 0]
        self.active = None
        self.completion = None
        self.deadline = None
        self.allocations = 0
        self.views = {}
        self.mutate = None

    def __call__(self, request: dict) -> dict | bytes | None:
        assert set(request) == {"arguments", "operation", "protocol", "request_id", "version"}
        assert request["protocol"] == "org.wobbegong.client-core-stdio/v4"
        assert request["version"] == {"major": 4, "minor": 0}
        assert request["request_id"] == self.next_id
        self.next_id += 1
        operation = request["operation"]
        if operation in _INVALIDATING:
            self.generation += 1
            self.views.clear()
        result, error = self._dispatch(operation, request["arguments"], request["request_id"])
        response = {
            "ok": error is None, "protocol": "org.wobbegong.client-core-stdio/v4",
            "request_id": request["request_id"], "version": {"major": 4, "minor": 0},
            "view_generation": self.generation,
        }
        if error is not None:
            response["error"] = {"code": error}
            if error == "MoratoriumActive":
                response["error"]["moratorium"] = "both"
        else:
            response["result"] = result
        return response if self.mutate is None else self.mutate(request, response)

    def _dispatch(self, operation: str, arguments: dict, now: int) -> tuple[dict | None, str | None]:
        def ok(result):
            return result, None

        def error(code):
            return None, code

        if operation == "get_status":
            return ok({"status": _fixture.STATUS})
        if operation == "create_profile":
            if self.created:
                return error("CapacityExceeded")
            self.created = True
            return ok(_fixture._locked_snapshot())
        if operation == "approve_second_device":
            if not self.created:
                return error("ApprovalRequired")
            if not self.locked:
                return error("AlreadyUnlocked")
            self.approved = True
            return ok(_fixture._locked_snapshot("approved"))
        if operation == "unlock_profile":
            if not self.approved:
                return error("ApprovalRequired")
            if not self.locked:
                return error("AlreadyUnlocked")
            self.locked = False
            self.room = self.active = None
            snapshot = _fixture._unlocked_snapshot()
            for room, count in zip(snapshot["rooms"], self.unread, strict=True):
                room["unread_count"] = count
            return ok(snapshot)
        if operation == "lock_profile":
            if self.locked:
                return error("AlreadyLocked")
            self.locked = True
            self.room = self.active = None
            self.allocations = 0
            return ok(_fixture._locked_snapshot("approved"))
        if operation == "invalidate_views":
            return ok({"invalidated": True})
        if operation in {"consume_attachment_view", "release_attachment_view"}:
            retained = self.views.pop(arguments["view_id"], None)
            if retained is None:
                return error("StaleView")
            if operation == "release_attachment_view":
                return ok({"released": True})
            attachment, expiry = retained
            if now >= expiry:
                return error("ViewExpired")
            return ok({"attachment": attachment})
        if self.locked:
            return error("ProfileLocked")
        if operation == "select_room":
            self.room = RoomSelector(arguments["room"])
            self.active = None
            index = tuple(RoomSelector).index(self.room)
            return ok(_fixture._selected_room(self.room, self.unread[index]))
        if operation == "verify_contribution_disabled":
            return error("MoratoriumActive")
        if self.room is None:
            return error("RoomSelectionRequired")
        if operation == "timeline_page":
            return ok(_fixture._timeline_page(arguments["start"], arguments["count"]))
        if operation == "search_room":
            return ok(_fixture._search_results(SearchTerm(arguments["term"]), arguments["maximum_results"]))
        if operation == "mark_room_read":
            self.unread[tuple(RoomSelector).index(self.room)] = 0
            return ok(_fixture._unread_state(tuple(self.unread)))
        if operation == "composer_preview":
            return ok({"composer": {"room": self.room.value, "template": arguments["template"],
                       "attachments": [_metadata(kind, {"status": "queued"}) for kind in arguments["attachments"]]}})
        if operation == "start_attachment":
            if self.active is not None and self.active["state"]["status"] in {"queued", "in-progress"}:
                return error("AttachmentRequestPending")
            if self.allocations == 64:
                return error("CapacityExceeded")
            self.allocations += 1
            self.active = _metadata(arguments["attachment"], {"status": "queued"})
            self.completion = arguments["completion"]
            self.deadline = now + 100
            return ok({"attachment": copy.deepcopy(self.active)})
        if self.active is None:
            return error("AttachmentRequestRequired")
        state = self.active["state"]
        pending = state["status"] in {"queued", "in-progress"}
        if operation == "capture_attachment_view":
            if len(self.views) == 8:
                return error("ViewCapacityExceeded")
            if pending and now >= self.deadline:
                return error("ViewExpired")
            expiry = min(now + 5000, self.deadline) if pending else now + 5000
            self.views[now] = copy.deepcopy(self.active), expiry
            return ok({"view": {"view_id": now}})
        if operation == "get_attachment":
            return ok({"attachment": copy.deepcopy(self.active)})
        if operation in {"advance_attachment", "cancel_attachment"}:
            if not pending:
                return error("DuplicateTerminalResult")
            if now >= self.deadline:
                next_state = {"status": "failed", "code": "deadline-expired", "retryable": True}
            elif operation == "cancel_attachment":
                next_state = {"status": "cancelled", "reason": "user"}
            else:
                progress = state.get("progress_basis_points", 0) + 2500
                if progress < 10000:
                    next_state = {"status": "in-progress", "progress_basis_points": progress}
                elif self.completion == "succeed":
                    next_state = {"status": "ready"}
                else:
                    next_state = {"status": "failed", "code": "synthetic-transient", "retryable": True}
            self.active["state"] = next_state
            return ok({"attachment": copy.deepcopy(self.active)})
        if operation == "retry_attachment":
            if self.allocations == 64:
                return error("CapacityExceeded")
            if state["status"] != "failed" or state["retryable"] is not True:
                return error("RequestNotRetryable")
            self.allocations += 1
            self.deadline = now + 100
            self.completion = "succeed"
            self.active["state"] = {"status": "queued"}
            return ok({"attachment": copy.deepcopy(self.active)})
        raise AssertionError("operation is outside the fixed oracle")


class GtkCoreV4Tests(unittest.TestCase):
    def session(self, oracle=None, *, timeout=0.5):
        oracle = _Oracle() if oracle is None else oracle
        factory = _fixture._Factory(oracle)
        session = V4StdioCoreSession("/opt/wobbegong/test-core-host", call_timeout_seconds=timeout,
                                     _popen_factory=factory)

        def cleanup():
            session.close()
            if factory.process is not None:
                factory.process.wait(timeout=2)
                self.assertIsNotNone(factory.process.poll())

        self.addCleanup(cleanup)
        return session, oracle, factory

    @staticmethod
    def ready(session):
        session.create_profile()
        session.approve_second_device()
        session.unlock_profile()
        session.select_room(RoomSelector.GENERAL)

    @staticmethod
    def start(session, *, document=False):
        return session.start_attachment(
            SyntheticAttachmentKind.DOCUMENT_METADATA if document else SyntheticAttachmentKind.IMAGE_METADATA,
            SyntheticCompletion.RETRYABLE_FAILURE if document else SyntheticCompletion.SUCCEED,
        )

    def assert_code(self, expected, action):
        with self.assertRaises(CoreSessionError) as raised:
            action()
        self.assertEqual(raised.exception.code, expected)

    def assert_terminal(self, session, action):
        self.assert_code("ProtocolViolation", action)
        self.assert_code("SessionClosed", session.service_status)

    @staticmethod
    def until(session, oracle, next_id):
        for _ in range(next_id - oracle.next_id):
            session.service_status()
        assert oracle.next_id == next_id

    def test_fixed_spawn_envelope_and_read_only_generation(self):
        session, oracle, factory = self.session()
        self.assertEqual(session.view_generation, 1)
        session.service_status()
        args, kwargs = factory.calls[0]
        self.assertEqual(args, (["/opt/wobbegong/test-core-host", "--stdio-protocol-v4"],))
        self.assertEqual(kwargs, {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE,
                         "stderr": subprocess.DEVNULL, "bufsize": 0, "close_fds": True,
                         "cwd": "/", "env": {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
                         "shell": False, "start_new_session": True})
        self.assertEqual(session.view_generation, oracle.generation)
        with self.assertRaises(AttributeError):
            session.view_generation = 100

    def test_invalid_constructor_inputs_do_not_spawn(self):
        for path in ("relative-host", "", "/tmp/fixed\x00suffix", "/" + "x" * 4097):
            with self.subTest(path_kind=len(path)):
                factory = _fixture._Factory(_Oracle())
                self.assert_code("InvalidCoreHost", lambda: V4StdioCoreSession(path, _popen_factory=factory))
                self.assertEqual(factory.calls, [])
        for timeout in (True, False, -1, 0, 31, float("nan"), float("inf"), None):
            with self.subTest(timeout=timeout):
                factory = _fixture._Factory(_Oracle())
                self.assert_code("InvalidTimeout", lambda: V4StdioCoreSession(
                    "/opt/wobbegong/test-core-host", call_timeout_seconds=timeout, _popen_factory=factory))
                self.assertEqual(factory.calls, [])

    def test_v3_spawn_and_envelope_are_not_relaxed_by_v4_import(self):
        add_generation = False
        def handler(request):
            response = {"ok": True, "protocol": "org.wobbegong.client-core-stdio/v3",
                        "version": {"major": 3, "minor": 0}, "request_id": request["request_id"],
                        "result": {"status": _fixture.STATUS}}
            if add_generation:
                response["view_generation"] = 1
            return response
        factory = _fixture._Factory(handler)
        session = V3StdioCoreSession("/opt/wobbegong/test-core-host", _popen_factory=factory)
        try:
            self.assertTrue(session.service_status().local_only)
            self.assertEqual(factory.calls[0][0][0],
                             ["/opt/wobbegong/test-core-host", "--stdio-protocol-v3"])
            add_generation = True
            self.assert_terminal(session, session.service_status)
        finally:
            session.close()
            factory.process.wait(timeout=2)

    def test_read_owned_uses_exactly_one_overall_operation_deadline(self):
        session, _, factory = self.session()
        self.ready(session)
        original = self.start(session)
        write_all = session._write_all
        deadlines = []
        def record(fd, frame, deadline):
            deadlines.append(deadline)
            return write_all(fd, frame, deadline)
        with mock.patch.object(session, "_write_all", side_effect=record):
            self.assertEqual(session.read_owned_attachment(), original)
        self.assertEqual(len(deadlines), 2)
        self.assertEqual(deadlines[0], deadlines[1])
        self.assertEqual([request["operation"] for request in factory.process.requests[-2:]],
                         ["capture_attachment_view", "consume_attachment_view"])

    def test_read_owned_single_flight_extends_between_its_two_wire_calls(self):
        session, _, factory = self.session()
        self.ready(session)
        original = self.start(session)
        entered, release = threading.Event(), threading.Event()
        consume = session.consume_attachment_view
        results, errors = [], []
        def delayed(lease):
            entered.set()
            if not release.wait(2):
                raise AssertionError("fixed consumption barrier not released")
            return consume(lease)
        def run():
            try:
                results.append(session.read_owned_attachment())
            except BaseException as error:
                errors.append(error)
        with mock.patch.object(session, "consume_attachment_view", side_effect=delayed):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            try:
                self.assertTrue(entered.wait(1))
                count = len(factory.process.requests)
                self.assert_code("SessionBusy", session.service_status)
                self.assert_code("SessionBusy", session.capture_attachment_view)
                self.assertEqual(len(factory.process.requests), count)
            finally:
                release.set()
                worker.join(2)
                self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results, [original])
        self.assertTrue(session.service_status().local_only)

    def test_pipe_timeout_is_bounded_terminal_and_reaped(self):
        session, oracle, factory = self.session(timeout=0.03)
        session.service_status()
        oracle.mutate = lambda _request, _response: None
        started = time.monotonic()
        self.assert_code("CoreTimeout", session.service_status)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assert_code("SessionClosed", session.service_status)
        factory.process.wait(timeout=2)
        self.assertIsNotNone(factory.process.poll())

    def test_legacy_metadata_workflow_is_preserved(self):
        session, oracle, _ = self.session()
        self.ready(session)
        self.assertTrue(session.service_status().local_only)
        self.assertEqual(len(session.timeline_page(0, 64).items), 64)
        self.assertEqual(len(session.search_room(next(iter(SearchTerm)), 20).items), 20)
        preview = session.composer_preview(ComposerTemplate.ACCESSIBILITY_CHECK,
                      (SyntheticAttachmentKind.IMAGE_METADATA, SyntheticAttachmentKind.DOCUMENT_METADATA))
        self.assertEqual(len(preview.attachments), 2)
        image = self.start(session)
        self.assertEqual(session.get_attachment(), image)
        self.assertEqual(session.advance_attachment().state.progress_basis_points, 2500)
        self.assertEqual(session.cancel_attachment().state.status, AttachmentStatus.CANCELLED)
        self.start(session, document=True)
        for _ in range(4):
            failed = session.advance_attachment()
        self.assertEqual(failed.state.failure_code, AsyncFailureCode.SYNTHETIC_TRANSIENT)
        self.assertTrue(failed.state.retryable)
        self.assertEqual(session.retry_attachment().state.status, AttachmentStatus.QUEUED)
        for _ in range(4):
            terminal = session.advance_attachment()
        self.assertEqual(terminal.state.status, AttachmentStatus.READY)
        self.assert_code("MoratoriumActive", lambda: session.verify_contribution_disabled(next(iter(ContributionResource))))
        session.mark_room_read()
        self.assertEqual(session.view_generation, oracle.generation)
        session.lock_profile()
        self.assert_code("ProfileLocked", session.get_attachment)
        session.unlock_profile()
        self.assert_code("RoomSelectionRequired", session.get_attachment)

    def test_envelope_drift_is_terminal_after_valid_baseline(self):
        mutations = [
            lambda value: value.pop("view_generation"),
            lambda value: value.update(view_generation=True),
            lambda value: value.update(view_generation=0),
            lambda value: value.update(view_generation=-1),
            lambda value: value.update(view_generation=2**63),
            lambda value: value.update(view_generation=1.0),
            lambda value: value.update(view_generation="1"),
            lambda value: value.update(view_generation=2),
            lambda value: value.update(protocol="org.wobbegong.client-core-stdio/v3"),
            lambda value: value.update(version={"major": 3, "minor": 0}),
            lambda value: value.update(version={"major": True, "minor": 0}),
            lambda value: value.update(version={"major": 4, "minor": 1}),
            lambda value: value.update(extra=True),
            lambda value: value.update(ok=1),
            lambda value: value.update(request_id=True),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(mutation=index):
                session, oracle, _ = self.session()
                session.service_status()
                def corrupt(_request, response):
                    mutate(response)
                    return response
                oracle.mutate = corrupt
                self.assert_terminal(session, session.service_status)

    def test_duplicate_generation_key_and_adjacent_frame_are_terminal(self):
        for duplicate_key in (True, False):
            with self.subTest(duplicate_key=duplicate_key):
                session, oracle, _ = self.session()
                session.service_status()
                def corrupt(_request, response):
                    frame = _fixture._frame(response)
                    if not duplicate_key:
                        return frame + frame
                    payload = frame[4:-1] + b',"view_generation":1}'
                    return struct.pack(">I", len(payload)) + payload
                oracle.mutate = corrupt
                self.assert_terminal(session, session.service_status)

    def test_owned_lease_is_immutable_redacted_and_consumption_is_one_use(self):
        session, _, factory = self.session()
        self.ready(session)
        original = self.start(session)
        lease = session.capture_attachment_view()
        self.assertNotIsInstance(lease, (int, str, dict))
        self.assertNotIn("synthetic-image", repr(lease))
        self.assertNotIn("/opt/", repr(lease))
        self.assertEqual(repr(lease), "<AttachmentViewLease>")
        with self.assertRaises((AttributeError, TypeError)):
            lease.unexpected = 1
        self.assertEqual(session.consume_attachment_view(lease), original)
        count = len(factory.process.requests)
        self.assert_code("StaleView", lambda: session.consume_attachment_view(lease))
        self.assertEqual(len(factory.process.requests), count + 1)
        self.assertEqual(factory.process.requests[-1]["arguments"],
                         factory.process.requests[-2]["arguments"])
        self.assertEqual(session.get_attachment(), original)

    def test_copied_lease_cannot_consume_the_original_live_slot(self):
        session, _, factory = self.session()
        self.ready(session)
        original = self.start(session)
        lease = session.capture_attachment_view()
        clone = copy.copy(lease)
        self.assertIsNot(clone, lease)
        count = len(factory.process.requests)
        self.assert_code("StaleView", lambda: session.consume_attachment_view(clone))
        self.assert_code("StaleView", lambda: session.release_attachment_view(clone))
        self.assertEqual(len(factory.process.requests), count)
        self.assertEqual(session.consume_attachment_view(lease), original)

    def test_generation_exhaustion_closes_without_sending_a_wrapped_attempt(self):
        session, _, factory = self.session()
        session.service_status()
        session._view_generation = 2**63 - 1
        count = len(factory.process.requests)
        self.assert_terminal(session, session.invalidate_views)
        self.assertEqual(len(factory.process.requests), count)

    def test_close_between_capture_and_consume_refuses_publication(self):
        session, _, factory = self.session()
        self.ready(session)
        self.start(session)
        capture = session.capture_attachment_view
        def closed_capture():
            lease = capture()
            session.close()
            return lease
        with mock.patch.object(session, "capture_attachment_view", side_effect=closed_capture):
            self.assert_code("SessionClosed", session.read_owned_attachment)
        self.assertEqual(factory.process.requests[-1]["operation"], "capture_attachment_view")
        self.assertEqual(session._views, {})

    def test_concurrent_close_after_capture_reply_has_a_terminal_typed_error(self):
        session, _, _ = self.session()
        self.ready(session)
        self.start(session)
        expect = session._expect_call
        replied = threading.Event()
        resume = threading.Event()
        failures = []
        def held_reply(*args, **kwargs):
            result = expect(*args, **kwargs)
            replied.set()
            if not resume.wait(2):
                raise AssertionError("test owner did not resume")
            return result
        def worker():
            try:
                session.capture_attachment_view()
            except BaseException as error:
                failures.append(error)
        with mock.patch.object(session, "_expect_call", side_effect=held_reply):
            thread = threading.Thread(target=worker, daemon=True)
            thread.start()
            try:
                self.assertTrue(replied.wait(2))
                session.close()
            finally:
                resume.set()
                thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(failures), 1)
        self.assertIsInstance(failures[0], CoreSessionError)
        self.assertEqual(failures[0].code, "SessionClosed")
        self.assertEqual(session._views, {})

    def test_unexpected_legacy_error_is_normalized_only_after_terminal_close(self):
        for closed in (False, True):
            with self.subTest(closed=closed):
                session, _, factory = self.session()
                self.ready(session)
                count = len(factory.process.requests)
                def interrupted_validator(*_args):
                    if closed:
                        session.close()
                    raise AttributeError("synthetic-private-exception-detail")
                with mock.patch.object(V3StdioCoreSession, "start_attachment",
                                       side_effect=interrupted_validator):
                    if closed:
                        self.assert_code("SessionClosed", lambda: self.start(session))
                        self.assertEqual(session._views, {})
                    else:
                        with self.assertRaises(AttributeError):
                            self.start(session)
                self.assertEqual(len(factory.process.requests), count)

    def test_foreign_or_wrong_type_lease_is_refused_before_io(self):
        first, _, _ = self.session()
        second, _, second_factory = self.session()
        self.ready(first)
        self.ready(second)
        self.start(first)
        self.start(second)
        lease = first.capture_attachment_view()
        for invalid in (lease, None, 1, True, "1", {"view_id": 6}, object()):
            for method in (second.consume_attachment_view, second.release_attachment_view):
                with self.subTest(kind=type(invalid).__name__, method=method.__name__):
                    count = len(second_factory.process.requests)
                    with self.assertRaises(CoreSessionError) as raised:
                        method(invalid)
                    self.assertIn(raised.exception.code, {"StaleView", "InvalidArgument"})
                    self.assertEqual(len(second_factory.process.requests), count)
        self.assertEqual(first.consume_attachment_view(lease).state.status, AttachmentStatus.QUEUED)

    def test_capacity_eight_release_reacquire_and_stale_release(self):
        session, _, factory = self.session()
        self.ready(session)
        self.start(session)
        leases = [session.capture_attachment_view() for _ in range(8)]
        self.assert_code("ViewCapacityExceeded", session.capture_attachment_view)
        self.assertIsNone(session.release_attachment_view(leases[0]))
        replacement = session.capture_attachment_view()
        self.assert_code("ViewCapacityExceeded", session.capture_attachment_view)
        count = len(factory.process.requests)
        self.assert_code("StaleView", lambda: session.release_attachment_view(leases[0]))
        self.assertEqual(len(factory.process.requests), count + 1)
        self.assert_code("StaleView", lambda: session.consume_attachment_view(leases[0]))
        for lease in leases[1:] + [replacement]:
            session.release_attachment_view(lease)
        self.assertEqual(session.read_owned_attachment().state.status, AttachmentStatus.QUEUED)

    def test_capture_access_error_precedence(self):
        session, _, _ = self.session()
        self.assert_code("ProfileLocked", session.capture_attachment_view)
        session.create_profile()
        self.assert_code("ProfileLocked", session.capture_attachment_view)
        session.approve_second_device()
        session.unlock_profile()
        self.assert_code("RoomSelectionRequired", session.capture_attachment_view)
        session.select_room(RoomSelector.GENERAL)
        self.assert_code("AttachmentRequestRequired", session.capture_attachment_view)
        self.start(session)
        self.assertEqual(session.read_owned_attachment().state.status, AttachmentStatus.QUEUED)

    def test_every_invalidating_attempt_clears_views_including_failed_same_state(self):
        actions = (
            (lambda s: s.unlock_profile(), "AlreadyUnlocked"),
            (lambda s: s.select_room(RoomSelector.GENERAL), None),
            (lambda s: self.start(s), "AttachmentRequestPending"),
            (lambda s: s.advance_attachment(), None),
            (lambda s: s.cancel_attachment(), None),
            (lambda s: s.retry_attachment(), "RequestNotRetryable"),
            (lambda s: s.invalidate_views(), None),
            (lambda s: s.lock_profile(), None),
        )
        for index, (action, error) in enumerate(actions):
            with self.subTest(action=index):
                session, oracle, _ = self.session()
                self.ready(session)
                self.start(session)
                lease = session.capture_attachment_view()
                previous = session.view_generation
                if error is None:
                    action(session)
                else:
                    self.assert_code(error, lambda: action(session))
                self.assertEqual(session.view_generation, previous + 1)
                self.assertEqual(session.view_generation, oracle.generation)
                self.assert_code("StaleView", lambda: session.consume_attachment_view(lease))

    def test_lock_reunlock_old_lease_cannot_be_replaced_with_new_attachment(self):
        session, _, _ = self.session()
        self.ready(session)
        self.start(session)
        old = session.capture_attachment_view()
        session.lock_profile()
        session.unlock_profile()
        session.select_room(RoomSelector.DIAGNOSTICS)
        current = self.start(session, document=True)
        self.assert_code("StaleView", lambda: session.consume_attachment_view(old))
        self.assertEqual(session.read_owned_attachment(), current)

    def test_pending_expiry_is_exact_and_does_not_advance_raw_state(self):
        session, oracle, _ = self.session()
        self.ready(session)
        original = self.start(session)
        first = session.capture_attachment_view()
        second = session.capture_attachment_view()
        self.until(session, oracle, oracle.deadline - 1)
        self.assertEqual(session.consume_attachment_view(first), original)
        self.assert_code("ViewExpired", lambda: session.consume_attachment_view(second))
        self.assert_code("StaleView", lambda: session.consume_attachment_view(second))
        self.assert_code("ViewExpired", session.capture_attachment_view)
        self.assertEqual(session.get_attachment(), original)
        self.assert_code("AttachmentRequestPending", lambda: self.start(session))
        self.assertEqual(session.get_attachment(), original)

    def test_expired_entries_still_fill_capacity_and_release_ignores_expiry(self):
        session, oracle, _ = self.session()
        self.ready(session)
        self.start(session)
        leases = [session.capture_attachment_view() for _ in range(8)]
        self.until(session, oracle, oracle.deadline)
        self.assert_code("ViewCapacityExceeded", session.capture_attachment_view)
        session.release_attachment_view(leases[0])
        self.assert_code("ViewExpired", session.capture_attachment_view)
        self.assert_code("ViewExpired", lambda: session.consume_attachment_view(leases[1]))
        self.assert_code("StaleView", lambda: session.release_attachment_view(leases[1]))
        session.invalidate_views()
        self.assert_code("StaleView", lambda: session.release_attachment_view(leases[2]))

    def test_advance_and_cancel_at_deadline_install_retryable_deadline_failure(self):
        for method_name in ("advance_attachment", "cancel_attachment"):
            with self.subTest(method=method_name):
                session, oracle, _ = self.session()
                self.ready(session)
                self.start(session)
                self.until(session, oracle, oracle.deadline)
                expired = getattr(session, method_name)()
                self.assertEqual(expired.state.status, AttachmentStatus.FAILED)
                self.assertEqual(expired.state.failure_code, AsyncFailureCode.DEADLINE_EXPIRED)
                self.assertIs(expired.state.retryable, True)
                self.assertEqual(session.read_owned_attachment(), expired)
                self.assert_code("DuplicateTerminalResult", session.advance_attachment)
                self.assert_code("DuplicateTerminalResult", session.cancel_attachment)
                retried = session.retry_attachment()
                self.assertEqual(retried.state.status, AttachmentStatus.QUEUED)
                new_deadline = oracle.deadline
                self.until(session, oracle, new_deadline - 1)
                self.assertEqual(session.advance_attachment().state.progress_basis_points, 2500)
                self.assertEqual(session.advance_attachment().state.failure_code, AsyncFailureCode.DEADLINE_EXPIRED)

    def test_terminal_capture_has_its_own_exact_five_thousand_unit_lifetime(self):
        session, oracle, _ = self.session()
        self.ready(session)
        self.start(session)
        terminal = session.cancel_attachment()
        first = session.capture_attachment_view()
        first_id = oracle.next_id - 1
        second = session.capture_attachment_view()
        self.until(session, oracle, first_id + 4999)
        self.assertEqual(session.consume_attachment_view(first), terminal)
        session.service_status()
        self.assert_code("ViewExpired", lambda: session.consume_attachment_view(second))
        self.assertEqual(session.read_owned_attachment(), terminal)

    def test_exact_request_capacity_and_retry_precedence_reset_only_on_lock(self):
        session, oracle, _ = self.session()
        self.ready(session)
        for index in range(64):
            if index:
                session.select_room(RoomSelector.GENERAL)
            self.start(session)
        self.assertEqual(oracle.allocations, 64)
        self.assert_code("CapacityExceeded", session.retry_attachment)
        self.assert_code("AttachmentRequestPending", lambda: self.start(session))
        session.cancel_attachment()
        self.assert_code("CapacityExceeded", lambda: self.start(session))
        session.lock_profile()
        session.unlock_profile()
        session.select_room(RoomSelector.GENERAL)
        self.assertEqual(self.start(session).state.status, AttachmentStatus.QUEUED)
        self.assertEqual(oracle.allocations, 1)

    def test_host_cannot_publish_a_successful_expired_capture(self):
        session, oracle, _ = self.session()
        self.ready(session)
        self.start(session)
        lease = session.capture_attachment_view()
        self.until(session, oracle, oracle.deadline)
        def corrupt(_request, response):
            response.pop("error", None)
            return {**response, "ok": True, "result": {"attachment": copy.deepcopy(oracle.active)}}
        oracle.mutate = corrupt
        self.assert_terminal(session, lambda: session.consume_attachment_view(lease))

    def test_deadline_outcome_cannot_replace_early_progress_or_late_cancellation(self):
        for expired in (False, True):
            with self.subTest(expired=expired):
                session, oracle, _ = self.session()
                self.ready(session)
                self.start(session)
                if expired:
                    self.until(session, oracle, oracle.deadline)
                def corrupt(_request, response):
                    response["result"]["attachment"]["state"] = (
                        {"status": "cancelled", "reason": "user"} if expired else
                        {"status": "failed", "code": "deadline-expired", "retryable": True})
                    return response
                oracle.mutate = corrupt
                self.assert_terminal(session, session.cancel_attachment if expired else session.advance_attachment)

    def test_hostile_capture_result_shape_or_identity_is_terminal(self):
        results = [{"view": {"view_id": True}}, {"view": {"view_id": 0}},
                   {"view": {"view_id": 2**63}}, {"view": {"view_id": 1}},
                   {"view": {"view_id": "6"}}, {"view": {"view_id": 6, "token": "forbidden"}},
                   {"view": {}}, {"view": {"view_id": 6}, "extra": True}]
        for result in results:
            with self.subTest(result=result):
                session, oracle, _ = self.session()
                self.ready(session)
                self.start(session)
                oracle.mutate = lambda _request, response: {**response, "result": result}
                self.assert_terminal(session, session.capture_attachment_view)

    def test_hostile_view_errors_cannot_replace_valid_known_outcomes(self):
        for operation, wrong in (("capture", "ViewExpired"), ("capture", "ViewCapacityExceeded"),
                                 ("capture", "ProfileLocked"), ("capture", "StaleView"),
                                 ("consume", "StaleView"), ("consume", "ViewExpired"),
                                 ("release", "ViewExpired"), ("release", "ProfileLocked")):
            with self.subTest(operation=operation, wrong=wrong):
                session, oracle, _ = self.session()
                self.ready(session)
                self.start(session)
                lease = session.capture_attachment_view()
                def corrupt(_request, response):
                    response.pop("result", None)
                    return {**response, "ok": False, "error": {"code": wrong}}
                oracle.mutate = corrupt
                action = session.capture_attachment_view if operation == "capture" else (
                    lambda: getattr(session, operation + "_attachment_view")(lease))
                self.assert_terminal(session, action)

    def test_hostile_consume_metadata_and_release_flags_are_terminal(self):
        for change in ("kind", "state", "extra", "release-int", "invalidate-int"):
            with self.subTest(change=change):
                session, oracle, _ = self.session()
                self.ready(session)
                self.start(session)
                lease = session.capture_attachment_view()
                def corrupt(_request, response):
                    if change == "kind":
                        response["result"] = {"attachment": _metadata(_DOCUMENT, {"status": "queued"})}
                    elif change == "state":
                        response["result"]["attachment"]["state"] = {"status": "ready"}
                    elif change == "extra":
                        response["result"]["attachment"]["content_key"] = "fixed-not-a-key"
                    elif change == "release-int":
                        response["result"] = {"released": 1}
                    else:
                        response["result"] = {"invalidated": 1}
                    return response
                oracle.mutate = corrupt
                action = (lambda: session.release_attachment_view(lease)) if change == "release-int" else (
                    session.invalidate_views if change == "invalidate-int" else lambda: session.consume_attachment_view(lease))
                self.assert_terminal(session, action)

    def test_close_refuses_old_lease_without_more_io(self):
        session, _, factory = self.session()
        self.ready(session)
        self.start(session)
        lease = session.capture_attachment_view()
        session.close()
        count = len(factory.process.requests)
        self.assert_code("SessionClosed", lambda: session.consume_attachment_view(lease))
        self.assertEqual(len(factory.process.requests), count)


@unittest.skipUnless(os.environ.get("WOBBEGONG_RESPONSE_CORE_HOST"), "explicit feature-host path required")
class GtkCoreV4RealHostTests(unittest.TestCase):
    def test_actual_feature_host_capture_replay_lock_and_retry_workflow(self):
        with V4StdioCoreSession(os.environ["WOBBEGONG_RESPONSE_CORE_HOST"], call_timeout_seconds=3.0) as session:
            GtkCoreV4Tests.ready(session)
            original = GtkCoreV4Tests.start(session)
            lease = session.capture_attachment_view()
            self.assertEqual(session.consume_attachment_view(lease), original)
            with self.assertRaises(CoreSessionError) as raised:
                session.consume_attachment_view(lease)
            self.assertEqual(raised.exception.code, "StaleView")
            session.cancel_attachment()
            GtkCoreV4Tests.start(session, document=True)
            for _ in range(4):
                session.advance_attachment()
            self.assertEqual(session.read_owned_attachment().state.failure_code, AsyncFailureCode.SYNTHETIC_TRANSIENT)
            session.retry_attachment()
            for _ in range(4):
                session.advance_attachment()
            self.assertEqual(session.read_owned_attachment().state.status, AttachmentStatus.READY)
            old = session.capture_attachment_view()
            session.lock_profile()
            session.unlock_profile()
            with self.assertRaises(CoreSessionError) as raised:
                session.consume_attachment_view(old)
            self.assertEqual(raised.exception.code, "StaleView")

    def test_actual_feature_host_expired_pending_read_and_cancel_deadline(self):
        with V4StdioCoreSession(os.environ["WOBBEGONG_RESPONSE_CORE_HOST"], call_timeout_seconds=3.0) as session:
            GtkCoreV4Tests.ready(session)
            original = GtkCoreV4Tests.start(session)  # Envelope 5; deadline 105.
            lease = session.capture_attachment_view()  # Envelope 6.
            for _ in range(98):
                session.service_status()  # Through envelope 104.
            with self.assertRaises(CoreSessionError) as raised:
                session.consume_attachment_view(lease)  # Exact deadline 105.
            self.assertEqual(raised.exception.code, "ViewExpired")
            self.assertEqual(session.get_attachment(), original)
            expired = session.cancel_attachment()
            self.assertEqual(expired.state.failure_code, AsyncFailureCode.DEADLINE_EXPIRED)
            self.assertIs(expired.state.retryable, True)
            self.assertEqual(session.read_owned_attachment(), expired)


if __name__ == "__main__":
    unittest.main()
