"""Deterministic close/validation races for the unchanged synthetic v3 wire."""

from __future__ import annotations

import inspect
import sys
import threading
import unittest
from unittest import mock

from tests.test_protocol import _Factory, _unread_state
from tests.test_protocol_v3 import _attachment_result, _error, _lifecycle, _success
from tests.test_real_host import _core_host_path
from wobbegong_linux_spike import core_session as v2
from wobbegong_linux_spike import core_session_v3 as v3
from wobbegong_linux_spike.model import ContributionResource, RoomSelector, SearchTerm
from wobbegong_linux_spike.model_v3 import (
    AttachmentStatus, ComposerTemplate, SyntheticAttachmentKind, SyntheticCompletion,
)


class _Host:
    """Fixed successful/denied responses, independent of retained-state code."""

    def __init__(self):
        self.kind = "synthetic-image-metadata"
        self.state = None
        self.unread = (5, 2, 0)
        self.capacity = False

    def __call__(self, request):
        operation = request["operation"]
        lifecycle = _lifecycle(request)
        if lifecycle is not None:
            if operation in {"create_profile", "unlock_profile", "lock_profile", "select_room"}:
                self.state = None
            if operation == "lock_profile":
                self.capacity = False
            if operation == "unlock_profile":
                for room, count in zip(lifecycle["result"]["rooms"], self.unread, strict=True):
                    room["unread_count"] = count
            return lifecycle
        if operation == "mark_room_read":
            self.unread = (0, 2, 0)
            return _success(request, _unread_state(self.unread))
        if operation == "start_attachment":
            if self.state is not None and self.state["status"] in {"queued", "in-progress"}:
                return _error(request, "AttachmentRequestPending")
            if self.capacity:
                return _error(request, "CapacityExceeded")
            self.kind = request["arguments"]["attachment"]
            self.state = {"status": "queued"}
        elif operation == "get_attachment":
            if self.state is None:
                return _error(request, "AttachmentRequestRequired")
        elif operation == "advance_attachment":
            self.state = {"status": "in-progress", "progress_basis_points": 2500}
        elif operation == "cancel_attachment":
            self.state = {"status": "cancelled", "reason": "user"}
        elif operation == "retry_attachment":
            if self.state != {"status": "failed", "code": "synthetic-transient", "retryable": True}:
                return _error(request, "RequestNotRetryable")
            self.state = {"status": "queued"}
        else:
            raise AssertionError("unexpected fixed fixture operation")
        return _success(request, _attachment_result(self.kind, self.state))


def _retained(session):
    return (session._profile_locked, session._selected_room, session._unread_counts,
            session._active_attachment, session._active_completion, session._capacity_exhausted)


_CLOSED = (True, None, (5, 2, 0), None, None, False)


class _Barrier:
    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def wait(self):
        self.entered.set()
        if not self.release.wait(3):
            raise AssertionError("fixed validation barrier was not released")

class _Worker:
    def __init__(self, session, action, *, trace=None):
        self.results = []
        self.errors = []
        self.after = []
        self.done = threading.Event()

        def run():
            try:
                if trace is not None:
                    sys.settrace(trace)
                self.results.append(action())
            except BaseException as error:
                self.errors.append(error)
            finally:
                sys.settrace(None)
                state = getattr(session, "_v3_operation_state", None)
                self.after.append((_retained(session), hasattr(state, "draft")))
                self.done.set()

        self.thread = threading.Thread(target=run, daemon=True)


class SessionCloseV3Tests(unittest.TestCase):
    def session(self):
        handler = _Host()
        factory = _Factory(handler)
        session = v3.V3StdioCoreSession("/opt/wobbegong/test-core-host", _popen_factory=factory)

        def cleanup():
            session.close()
            factory.process.wait(timeout=2)

        self.addCleanup(cleanup)
        session.service_status()
        session.create_profile()
        session.approve_second_device()
        return session, handler, factory

    @staticmethod
    def ready(session):
        session.unlock_profile()
        session.select_room(RoomSelector.GENERAL)

    @staticmethod
    def start(session):
        return session.start_attachment(SyntheticAttachmentKind.IMAGE_METADATA, SyntheticCompletion.SUCCEED)

    def assert_code(self, code, action):
        with self.assertRaises(v3.CoreSessionError) as raised:
            action()
        self.assertEqual(raised.exception.code, code)

    def assert_worker_error(self, worker, code):
        self.assertEqual(worker.results, [])
        self.assertEqual(len(worker.errors), 1)
        self.assertIsInstance(worker.errors[0], v3.CoreSessionError)
        self.assertEqual(worker.errors[0].code, code)
        # Observe cleanup from the same thread that owned the private draft.
        self.assertEqual(worker.after, [(_CLOSED, False)])

    def join(self, *workers):
        for worker in workers:
            worker.thread.join(2)
            self.assertFalse(worker.thread.is_alive(), "owned validation worker did not stop")

    def held_decoder(self, session, action, module, name, *, close=True):
        original = getattr(module, name)
        barrier = _Barrier()
        decoded = []

        def held(*args, **kwargs):
            result = original(*args, **kwargs)
            decoded.append(result)
            barrier.wait()
            return result

        worker = _Worker(session, action)
        with mock.patch.object(module, name, side_effect=held):
            worker.thread.start()
            try:
                self.assertTrue(barrier.entered.wait(1), "decoder barrier was not reached")
                self.assertEqual(len(decoded), 1, "valid decoding control did not complete")
                if close:
                    session.close()
                    self.assertEqual(_retained(session), _CLOSED)
                barrier.release.set()
                self.assertTrue(worker.done.wait(1))
            finally:
                barrier.release.set()
                self.join(worker)
        return worker

    def test_late_unlocked_snapshot_is_not_returned_or_committed(self):
        session, _, _ = self.session()
        worker = self.held_decoder(session, session.unlock_profile, v2, "_decode_snapshot")
        self.assert_worker_error(worker, "SessionClosed")
        self.assertEqual(_retained(session), _CLOSED)

    def test_late_room_and_unread_results_cannot_repopulate_closed_state(self):
        for operation in ("room", "unread"):
            with self.subTest(operation=operation):
                session, _, _ = self.session()
                self.ready(session)
                if operation == "room":
                    action = lambda: session.select_room(RoomSelector.ACCESSIBILITY)
                    decoder = "_decode_selected_room"
                else:
                    action, decoder = session.mark_room_read, "_decode_unread_state"
                worker = self.held_decoder(session, action, v2, decoder)
                self.assert_worker_error(worker, "SessionClosed")
                self.assertEqual(_retained(session), _CLOSED)

    def test_late_start_advance_and_cancel_assignment_cannot_return_content(self):
        for operation in ("start", "advance", "cancel"):
            with self.subTest(operation=operation):
                session, _, _ = self.session()
                self.ready(session)
                if operation == "start":
                    action = lambda: self.start(session)
                else:
                    self.start(session)
                    action = getattr(session, operation + "_attachment")
                worker = self.held_decoder(session, action, v3, "_decode_attachment_result")
                self.assert_worker_error(worker, "SessionClosed")
                self.assertEqual(_retained(session), _CLOSED)

    @staticmethod
    def trace_line(method, text, barrier, *, after=False):
        method = inspect.unwrap(method)
        lines, start = inspect.getsourcelines(method)
        matches = [start + index for index, line in enumerate(lines) if line.strip() == text]
        if len(matches) != 1:
            raise AssertionError("fixed race trace location is not unique")
        code, target = method.__code__, matches[0]
        triggered = False
        armed = False

        def trace(frame, event, _arg):
            nonlocal triggered, armed
            if not triggered and event == "line" and frame.f_code is code:
                if armed or (frame.f_lineno == target and not after):
                    triggered = True
                    barrier.wait()
                elif frame.f_lineno == target:
                    armed = True
            return trace

        return trace

    def test_close_between_pending_check_and_reread_has_no_attribute_error(self):
        session, _, factory = self.session()
        self.ready(session)
        self.start(session)
        barrier = _Barrier()
        trace = self.trace_line(v3.V3StdioCoreSession.start_attachment,
                                "and self._active_attachment.state.pending", barrier)
        worker = _Worker(session, lambda: self.start(session), trace=trace)
        calls = len(factory.process.requests)
        worker.thread.start()
        try:
            self.assertTrue(barrier.entered.wait(1))
            session.close()
            self.assertEqual(_retained(session), _CLOSED)
            barrier.release.set()
            self.assertTrue(worker.done.wait(1))
            self.assert_worker_error(worker, "SessionClosed")
            self.assertEqual(len(factory.process.requests), calls)
        finally:
            barrier.release.set()
            self.join(worker)

    def test_late_retry_assignment_is_private_until_terminal_rejection(self):
        session, host, _ = self.session()
        self.ready(session)
        # Independent fixed FAILED reply establishes a retryable starting point.
        host.state = {"status": "failed", "code": "synthetic-transient", "retryable": True}
        session._active_attachment = v3._decode_attachment_result(
            _attachment_result(host.kind, host.state)
        )
        session._active_completion = SyntheticCompletion.RETRYABLE_FAILURE
        before_write, after_write = _Barrier(), _Barrier()
        method = inspect.unwrap(v3.V3StdioCoreSession.retry_attachment)
        first = self.trace_line(method, "self._active_attachment = view", before_write)
        second = self.trace_line(method, "self._active_completion = SyntheticCompletion.SUCCEED", after_write)

        def trace(frame, event, arg):
            first(frame, event, arg)
            second(frame, event, arg)
            return trace

        worker = _Worker(session, session.retry_attachment, trace=trace)
        worker.thread.start()
        try:
            self.assertTrue(before_write.entered.wait(1))
            session.close()
            self.assertEqual(_retained(session), _CLOSED)
            before_write.release.set()
            self.assertTrue(after_write.entered.wait(1))
            # The executing worker has now written its new queued draft. That
            # write must never become visible in the already-closed shared cache.
            self.assertFalse(worker.done.is_set())
            self.assertEqual(_retained(session), _CLOSED)
        finally:
            before_write.release.set()
            after_write.release.set()
            self.join(worker)
        self.assert_worker_error(worker, "SessionClosed")

    def test_late_modeled_capacity_mutation_preserves_error_but_not_cache(self):
        session, host, _ = self.session()
        self.ready(session)
        host.capacity = True
        barrier = _Barrier()
        trace = self.trace_line(v3.V3StdioCoreSession._call,
                                "self._capacity_exhausted = True", barrier)
        worker = _Worker(session, lambda: self.start(session), trace=trace)
        worker.thread.start()
        try:
            self.assertTrue(barrier.entered.wait(1))
            session.close()
            self.assertEqual(_retained(session), _CLOSED)
            barrier.release.set()
            self.assertTrue(worker.done.wait(1))
            self.assert_worker_error(worker, "CapacityExceeded")
            self.assertEqual(_retained(session), _CLOSED)
        finally:
            barrier.release.set()
            self.join(worker)

    @staticmethod
    def public_calls(session):
        return (
            session.service_status, session.create_profile, session.approve_second_device,
            session.unlock_profile, session.lock_profile,
            lambda: session.select_room(RoomSelector.GENERAL),
            lambda: session.timeline_page(0, 64),
            lambda: session.search_room(next(iter(SearchTerm)), 20),
            session.mark_room_read,
            lambda: session.verify_contribution_disabled(next(iter(ContributionResource))),
            lambda: session.composer_preview(ComposerTemplate.STATUS_CHECK, ()),
            lambda: SessionCloseV3Tests.start(session), session.get_attachment,
            session.advance_attachment, session.cancel_attachment, session.retry_attachment,
        )

    def test_all_public_rpcs_remain_single_flight_after_pipe_reply_during_decode(self):
        session, _, factory = self.session()
        self.ready(session)
        original = v3._decode_attachment_result
        before = _retained(session)
        barrier = _Barrier()

        def held(*args, **kwargs):
            decoded = original(*args, **kwargs)
            barrier.wait()
            return decoded

        worker = _Worker(session, lambda: self.start(session))
        with mock.patch.object(v3, "_decode_attachment_result", side_effect=held):
            worker.thread.start()
            try:
                self.assertTrue(barrier.entered.wait(1))
                count = len(factory.process.requests)
                for index, action in enumerate(self.public_calls(session)):
                    with self.subTest(operation=index):
                        self.assert_code("SessionBusy", action)
                        self.assertEqual(len(factory.process.requests), count)
                self.assertEqual(_retained(session), before)
            finally:
                barrier.release.set()
                self.join(worker)
        self.assertEqual(worker.errors, [])
        self.assertEqual(len(worker.results), 1)
        self.assertEqual(worker.results[0].state.status, AttachmentStatus.QUEUED)
        self.assertIs(session._active_attachment, worker.results[0])
        self.assertEqual(worker.after, [(_retained(session), False)])
        self.assertTrue(session.service_status().local_only)

    def test_uncommitted_room_and_unread_changes_are_invisible_until_return(self):
        for method, assignment, expected_room, expected_unread in (
            (v2.StdioCoreSession.select_room, "self._selected_room = selector", RoomSelector.ACCESSIBILITY, (5, 2, 0)),
            (v2.StdioCoreSession.mark_room_read, "self._unread_counts = expected_tuple", RoomSelector.GENERAL, (0, 2, 0)),
        ):
            with self.subTest(method=method.__name__):
                session, _, _ = self.session()
                self.ready(session)
                before = _retained(session)
                barrier = _Barrier()
                trace = self.trace_line(method, assignment, barrier, after=True)
                action = (lambda: session.select_room(RoomSelector.ACCESSIBILITY)) if method.__name__ == "select_room" else session.mark_room_read
                worker = _Worker(session, action, trace=trace)
                worker.thread.start()
                try:
                    self.assertTrue(barrier.entered.wait(1))
                    self.assertEqual(_retained(session), before)
                finally:
                    barrier.release.set()
                    self.join(worker)
                self.assertEqual(worker.errors, [])
                self.assertEqual(len(worker.results), 1)
                self.assertEqual(session._selected_room, expected_room)
                self.assertEqual(session._unread_counts, expected_unread)
                self.assertEqual(worker.after, [(_retained(session), False)])

    def test_close_revokes_before_blocked_process_cleanup_and_worker_unwind(self):
        session, _, factory = self.session()
        self.ready(session)
        self.start(session)
        decoder_barrier, cleanup_barrier = _Barrier(), _Barrier()
        decoder, wait = v3._decode_attachment_result, factory.process.wait

        def held_decode(*args, **kwargs):
            result = decoder(*args, **kwargs)
            decoder_barrier.wait()
            return result

        def held_wait(timeout=None):
            cleanup_barrier.wait()
            return wait(timeout=timeout)

        worker = _Worker(session, session.advance_attachment)
        closer = _Worker(session, session.close)
        started = [worker]
        with mock.patch.object(v3, "_decode_attachment_result", side_effect=held_decode), \
                mock.patch.object(factory.process, "poll", return_value=None), \
                mock.patch.object(factory.process, "wait", side_effect=held_wait):
            worker.thread.start()
            try:
                self.assertTrue(decoder_barrier.entered.wait(1))
                closer.thread.start()
                started.append(closer)
                self.assertTrue(cleanup_barrier.entered.wait(1))
                self.assertFalse(closer.done.is_set())
                self.assertEqual(_retained(session), _CLOSED)
                count = len(factory.process.requests)
                for action in self.public_calls(session):
                    self.assert_code("SessionClosed", action)
                self.assert_code("SessionClosed", lambda: session.select_room(object()))
                self.assert_code("SessionClosed", lambda: session.timeline_page(-1, 0))
                self.assertEqual(len(factory.process.requests), count)
                decoder_barrier.release.set()
                self.assertTrue(worker.done.wait(1))
                self.assert_worker_error(worker, "SessionClosed")
                self.assertFalse(closer.done.is_set())
            finally:
                decoder_barrier.release.set()
                cleanup_barrier.release.set()
                self.join(*started)
        self.assertEqual(closer.errors, [])
        self.assertEqual(_retained(session), _CLOSED)

    def test_typed_decoder_error_is_preserved_after_close_without_a_draft(self):
        session, _, _ = self.session()
        self.ready(session)
        barrier = _Barrier()

        def denied(*_args, **_kwargs):
            barrier.wait()
            raise v3.CoreSessionError("ProtocolViolation", "fixed decoder refusal")

        worker = _Worker(session, lambda: self.start(session))
        with mock.patch.object(v3, "_decode_attachment_result", side_effect=denied):
            worker.thread.start()
            try:
                self.assertTrue(barrier.entered.wait(1))
                session.close()
            finally:
                barrier.release.set()
                self.join(worker)
        self.assert_worker_error(worker, "ProtocolViolation")

    def test_keyboard_interrupt_at_success_and_denial_commit_closes_and_unwinds(self):
        source, start = inspect.getsourcelines(v3._v3_operation)
        targets = [start + index for index, line in enumerate(source)
                   if line.strip() == "self._v3_retained = self._v3_operation_state.draft"]
        self.assertEqual(len(targets), 2, "fixed commit locations changed")
        for denied in (False, True):
            with self.subTest(denied=denied):
                session, host, factory = self.session()
                self.ready(session)
                host.capacity = denied
                target = targets[0 if denied else 1]
                code = v3.V3StdioCoreSession.start_attachment.__code__
                interrupted = []

                def trace(frame, event, _arg):
                    if not interrupted and event == "line" and frame.f_code is code and frame.f_lineno == target:
                        interrupted.append(True)
                        raise KeyboardInterrupt("fixed synthetic publication interruption")
                    return trace

                worker = _Worker(session, lambda: self.start(session), trace=trace)
                worker.thread.start()
                try:
                    self.assertTrue(worker.done.wait(2), "interrupted commit did not unwind")
                finally:
                    self.join(worker)
                self.assertEqual(interrupted, [True])
                self.assertEqual(worker.results, [])
                self.assertEqual(len(worker.errors), 1)
                self.assertIsInstance(worker.errors[0], KeyboardInterrupt)
                self.assertEqual(worker.after, [(_CLOSED, False)])
                self.assertEqual(_retained(session), _CLOSED)
                self.assert_code("SessionClosed", session.service_status)
                for guard in (session._v3_state_guard, session._v3_operation_lock):
                    acquired = guard.acquire(blocking=False)
                    self.assertTrue(acquired, "publication interruption retained a guard")
                    if acquired:
                        guard.release()
                factory.process.wait(timeout=2)
                self.assertIsNotNone(factory.process.poll())

    def test_valid_modeled_denials_and_idle_lock_reunlock_are_unchanged(self):
        session, host, _ = self.session()
        self.ready(session)
        self.assert_code("AttachmentRequestRequired", session.get_attachment)
        original = self.start(session)
        self.assert_code("AttachmentRequestPending", lambda: self.start(session))
        self.assert_code("RequestNotRetryable", session.retry_attachment)
        self.assertEqual(session.get_attachment(), original)
        session.cancel_attachment()
        host.capacity = True
        self.assert_code("CapacityExceeded", lambda: self.start(session))
        self.assertTrue(session._capacity_exhausted)
        self.assertTrue(session.service_status().local_only)
        self.assertTrue(session.lock_profile().profile.locked)
        self.assertFalse(session._capacity_exhausted)
        self.assertFalse(session.unlock_profile().profile.locked)
        session.select_room(RoomSelector.GENERAL)
        self.assertEqual(self.start(session).state.status, AttachmentStatus.QUEUED)
        self.assertFalse(hasattr(session._v3_operation_state, "draft"))


class RealSessionCloseV3Tests(unittest.TestCase):
    # Reuse helpers without inheriting and duplicating the fake test methods.
    ready = staticmethod(SessionCloseV3Tests.ready)
    start = staticmethod(SessionCloseV3Tests.start)
    join = SessionCloseV3Tests.join
    held_decoder = SessionCloseV3Tests.held_decoder
    assert_worker_error = SessionCloseV3Tests.assert_worker_error
    def test_actual_host_late_attachment_decoder_is_refused_after_close(self):
        host = _core_host_path()
        session = v3.V3StdioCoreSession(str(host), call_timeout_seconds=3.0)
        process = session._process
        try:
            session.create_profile()
            session.approve_second_device()
            self.ready(session)
            self.start(session)
            worker = self.held_decoder(session, session.advance_attachment, v3, "_decode_attachment_result")
            self.assert_worker_error(worker, "SessionClosed")
            self.assertEqual(_retained(session), _CLOSED)
        finally:
            session.close()
            process.wait(timeout=2)
        self.assertIsNotNone(process.poll())


if __name__ == "__main__":
    unittest.main()
