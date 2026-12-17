"""Local interruption ownership; these tests do not acknowledge an OS lock."""

from __future__ import annotations

import threading
import unittest
from collections.abc import Callable

from wobbegong_linux_spike.controller_v3 import SpikeControllerV3
from wobbegong_linux_spike.core_session import CoreSessionError
from wobbegong_linux_spike.fake_session_v3 import FakeCoreSessionV3
from wobbegong_linux_spike.model import RoomSelector, SearchTerm


class _ControlledSession(FakeCoreSessionV3):
    def __init__(self) -> None:
        super().__init__()
        self.close_calls = 0
        self.close_count_guard = threading.Lock()
        self.close_entered = threading.Event()
        self.close_release = threading.Event()
        self.close_release.set()
        self.close_error = False
        self.reply_entered = threading.Event()
        self.reply_release = threading.Event()
        self.hold_reply = False
        self.reply_error: str | None = None

    def get_attachment(self):  # type: ignore[no-untyped-def]
        attachment = super().get_attachment()
        if self.hold_reply:
            self.reply_entered.set()
            if not self.reply_release.wait(3):
                raise AssertionError("fixed fake reply was not released")
        if self.reply_error is not None:
            raise CoreSessionError(self.reply_error, "fixed synthetic response failure")
        return attachment

    def close(self) -> None:
        with self.close_count_guard:
            self.close_calls += 1
        self.close_entered.set()
        if not self.close_release.wait(3):
            raise AssertionError("fixed fake close was not released")
        super().close()
        if self.close_error:
            raise CoreSessionError("CoreUnavailable", "fixed synthetic close failure")


class _Worker:
    def __init__(self, action: Callable[[], object]) -> None:
        self.results: list[object] = []
        self.errors: list[BaseException] = []
        self.done = threading.Event()

        def run() -> None:
            try:
                self.results.append(action())
            except BaseException as error:
                self.errors.append(error)
            finally:
                self.done.set()

        self.thread = threading.Thread(target=run, daemon=True)


class InterruptLockTests(unittest.TestCase):
    def ready(self) -> tuple[_ControlledSession, SpikeControllerV3]:
        session = _ControlledSession()
        controller = SpikeControllerV3(session)

        def cleanup() -> None:
            session.reply_release.set()
            session.close_release.set()
            controller.close()

        self.addCleanup(cleanup)
        self.assertIs(controller.session_ended, False)
        controller.initialize()
        controller.create_profile()
        controller.approve_second_device()
        controller.unlock_profile()
        controller.select_room(RoomSelector.GENERAL)
        controller.load_timeline_page()
        controller.search_room(next(iter(SearchTerm)))
        controller.prepare_fixed_composer_preview()
        controller.start_cancellable_image_attachment()
        self.assertTrue(controller.state.unlocked)
        self.assertTrue(controller.state.rooms)
        self.assertTrue(controller.state.timeline)
        self.assertTrue(controller.state.search_results)
        self.assertIsNotNone(controller.state.composer_preview)
        self.assertIsNotNone(controller.state.attachment)
        return session, controller

    def assert_code(self, code: str, action: Callable[[], object]) -> None:
        with self.assertRaises(CoreSessionError) as raised:
            action()
        self.assertEqual(raised.exception.code, code)

    def assert_redacted(self, controller: SpikeControllerV3) -> None:
        state = controller.state
        self.assertIs(controller.session_ended, True)
        self.assertFalse(state.unlocked)
        self.assertEqual(state.community_title, "")
        self.assertEqual(state.rooms, ())
        self.assertIsNone(state.selected_room)
        self.assertEqual(state.timeline, ())
        self.assertEqual(state.timeline_total, 0)
        self.assertIsNone(state.timeline_start)
        self.assertEqual(state.timeline_next_start, 0)
        self.assertFalse(state.timeline_has_more)
        self.assertIsNone(state.search_term)
        self.assertEqual(state.search_results, ())
        self.assertEqual(state.total_unread, 0)
        self.assertEqual(state.contributions, ())
        self.assertIsNone(state.composer_preview)
        self.assertIsNone(state.attachment)

    def finish(self, session: _ControlledSession, *workers: _Worker) -> None:
        session.reply_release.set()
        session.close_release.set()
        for worker in workers:
            worker.thread.join(2)
            self.assertFalse(worker.thread.is_alive(), "owned fake worker did not stop")

    def test_end_is_immediate_local_redaction_without_close_or_lock_rpc(self) -> None:
        session, controller = self.ready()
        calls = list(session.calls)
        controller.end_local_session()
        self.assert_redacted(controller)
        self.assertEqual(session.calls, calls)
        self.assertEqual(session.close_calls, 0)
        self.assertFalse(session._closed)
        # The fake core did not process a lock: this is local display fencing.
        self.assertFalse(session._locked)
        with self.assertRaises(AttributeError):
            controller.session_ended = False

    def test_repeated_end_and_close_keep_redaction_and_close_exactly_once(self) -> None:
        session, controller = self.ready()
        controller.end_local_session()
        ended = controller.state
        for _ in range(4):
            controller.end_local_session()
            self.assertIs(controller.state, ended)
            self.assertEqual(session.close_calls, 0)
        controller.close()
        self.assertEqual(session.close_calls, 1)
        self.assertTrue(session._closed)
        for _ in range(4):
            controller.close()
            controller.end_local_session()
            self.assertIs(controller.state, ended)
            self.assertEqual(session.close_calls, 1)

    def test_reserved_worker_is_never_dispatched_after_local_end(self) -> None:
        session, controller = self.ready()
        ticket = controller.begin_async_action()
        controller.end_local_session()
        ended, calls = controller.state, list(session.calls)
        invoked: list[bool] = []
        self.assertFalse(controller.run_async_action(ticket, lambda: invoked.append(True)))
        self.assertEqual(invoked, [])
        self.assertFalse(controller.complete_async_action(ticket))
        self.assertFalse(controller.complete_async_action(ticket, "CoreTimeout"))
        self.assertIs(controller.state, ended)
        self.assertEqual(session.calls, calls)
        self.assertEqual(session.close_calls, 0)

    def test_ready_worker_result_cannot_publish_after_local_end(self) -> None:
        session, controller = self.ready()
        ticket = controller.begin_async_action()
        before = controller.state
        self.assertTrue(controller.run_async_action(ticket, controller.advance_attachment))
        self.assertIs(controller.state, before)
        controller.end_local_session()
        ended = controller.state
        for error in (None, "InvalidState", "CoreTimeout", "unsafe/private/detail"):
            self.assertFalse(controller.complete_async_action(ticket, error))
            self.assertIs(controller.state, ended)
        self.assert_redacted(controller)
        self.assertEqual(session.close_calls, 0)

    def test_running_worker_late_success_or_error_never_restores_projection(self) -> None:
        for error in (None, "InvalidState", "CoreUnavailable"):
            with self.subTest(error=error):
                session, controller = self.ready()
                session.hold_reply = True
                session.reply_error = error
                ticket = controller.begin_async_action()
                returned: list[object] = []

                def action() -> None:
                    returned.append(controller.refresh_attachment())

                worker = _Worker(lambda: controller.run_async_action(ticket, action))
                worker.thread.start()
                try:
                    self.assertTrue(session.reply_entered.wait(1))
                    calls = list(session.calls)
                    controller.end_local_session()
                    ended = controller.state
                    self.assert_redacted(controller)
                    self.assertEqual(session.close_calls, 0)
                    self.assertEqual(session.calls, calls)
                    session.reply_release.set()
                    self.assertTrue(worker.done.wait(1))
                    self.assertFalse(controller.complete_async_action(ticket, error))
                    self.assertIs(controller.state, ended)
                    if error is None:
                        self.assertEqual(worker.errors, [])
                        self.assertEqual(returned, [ended])
                    else:
                        self.assertEqual(returned, [])
                        self.assertEqual(len(worker.errors), 1)
                        self.assertIsInstance(worker.errors[0], CoreSessionError)
                        self.assertEqual(worker.errors[0].code, error)
                    controller.close()
                    self.assertEqual(session.close_calls, 1)
                finally:
                    self.finish(session, worker)

    def test_worker_admitted_before_end_cannot_make_a_late_core_call(self) -> None:
        session, controller = self.ready()
        ticket = controller.begin_async_action()
        entered, release = threading.Event(), threading.Event()

        def action() -> None:
            entered.set()
            if not release.wait(3):
                raise AssertionError("fixed dispatch barrier not released")
            controller.refresh_attachment()

        worker = _Worker(lambda: controller.run_async_action(ticket, action))
        worker.thread.start()
        try:
            self.assertTrue(entered.wait(1))
            controller.end_local_session()
            calls = list(session.calls)
            release.set()
            self.assertTrue(worker.done.wait(1))
            self.assertEqual(len(worker.errors), 1)
            self.assertEqual(worker.errors[0].code, "SessionClosed")
            self.assertEqual(session.calls, calls)
            self.assertFalse(controller.complete_async_action(ticket, "SessionClosed"))
            self.assert_redacted(controller)
        finally:
            release.set()
            self.finish(session, worker)

    def test_terminal_commands_refuse_without_touching_session(self) -> None:
        session, controller = self.ready()
        controller.end_local_session()
        calls = list(session.calls)
        actions = (
            controller.begin_async_action, controller.initialize, controller.create_profile,
            controller.approve_second_device, controller.unlock_profile, controller.lock_profile,
            lambda: controller.select_room(RoomSelector.DIAGNOSTICS),
            controller.load_timeline_page,
            lambda: controller.search_room(next(iter(SearchTerm))),
            controller.prepare_fixed_composer_preview,
            controller.start_cancellable_image_attachment,
            controller.start_retryable_document_attachment, controller.refresh_attachment,
            controller.advance_attachment, controller.cancel_attachment, controller.retry_attachment,
        )
        for action in actions:
            with self.subTest(action=action.__name__):
                self.assert_code("SessionClosed", action)
        self.assertEqual(session.calls, calls)
        self.assertEqual(session.close_calls, 0)
        self.assert_redacted(controller)

    def test_concurrent_close_is_once_and_does_not_hold_state_guard(self) -> None:
        session, controller = self.ready()
        ticket = controller.begin_async_action()
        session.close_release.clear()
        closer = _Worker(controller.close)
        second_closer = _Worker(controller.close)

        def probe() -> None:
            self.assert_redacted(controller)
            controller.end_local_session()
            self.assert_code("SessionClosed", controller.begin_async_action)
            self.assertFalse(controller.complete_async_action(ticket))

        observer = _Worker(probe)
        closer.thread.start()
        started = [closer]
        try:
            self.assertTrue(session.close_entered.wait(1))
            second_closer.thread.start()
            started.append(second_closer)
            observer.thread.start()
            started.append(observer)
            self.assertTrue(observer.done.wait(1), "close held the controller state guard")
            self.assertEqual(observer.errors, [])
            self.assertTrue(second_closer.done.wait(1), "duplicate close waited on session cleanup")
            self.assertEqual(second_closer.errors, [])
            self.assertFalse(closer.done.is_set())
            self.assertEqual(session.close_calls, 1)
            self.assertFalse(session.close_release.is_set())
        finally:
            self.finish(session, *started)
        self.assertEqual(closer.errors, [])
        self.assertEqual(session.close_calls, 1)

    def test_terminal_error_path_and_concurrent_close_share_once_latch(self) -> None:
        session, controller = self.ready()
        session.close_release.clear()
        terminal = _Worker(lambda: controller.record_safe_error("CoreTimeout"))
        closer = _Worker(controller.close)
        terminal.thread.start()
        started = [terminal]
        try:
            self.assertTrue(session.close_entered.wait(1))
            closer.thread.start()
            started.append(closer)
            self.assertTrue(closer.done.wait(1))
            self.assertEqual(closer.errors, [])
            self.assertEqual(session.close_calls, 1)
        finally:
            self.finish(session, *started)
        self.assertEqual(terminal.errors, [])
        self.assert_redacted(controller)
        controller.close()
        self.assertEqual(session.close_calls, 1)

    def test_all_terminal_paths_leave_one_close_for_all_later_callers(self) -> None:
        for path in ("completion", "record-error", "worker-error"):
            with self.subTest(path=path):
                session, controller = self.ready()
                if path == "completion":
                    ticket = controller.begin_async_action()
                    controller.run_async_action(ticket, controller.advance_attachment)
                    self.assertFalse(controller.complete_async_action(ticket, "CoreTimeout"))
                elif path == "record-error":
                    controller.record_safe_error("CoreUnavailable")
                else:
                    session.reply_error = "CoreUnavailable"
                    self.assert_code("CoreUnavailable", controller.refresh_attachment)
                self.assert_redacted(controller)
                self.assertEqual(session.close_calls, 1)
                controller.end_local_session()
                controller.close()
                controller.close()
                self.assertEqual(session.close_calls, 1)

    def test_close_failure_still_cannot_invoke_underlying_close_twice(self) -> None:
        session, controller = self.ready()
        controller.end_local_session()
        session.close_error = True
        self.assert_code("CoreUnavailable", controller.close)
        self.assert_redacted(controller)
        controller.close()
        controller.end_local_session()
        self.assertEqual(session.close_calls, 1)

    def test_idle_lock_redaction_and_acknowledged_lock_remain_reunlockable(self) -> None:
        session, controller = self.ready()
        controller.redact_for_lock_attempt()
        self.assertIs(controller.session_ended, False)
        self.assertFalse(controller.state.unlocked)
        self.assertIsNone(controller.state.attachment)
        self.assertEqual(session.calls.count("lock_profile"), 0)
        locked = controller.lock_profile()
        self.assertTrue(locked.profile.locked)
        self.assertIs(controller.session_ended, False)
        self.assertEqual(session.calls.count("lock_profile"), 1)
        self.assertEqual(session.close_calls, 0)
        unlocked = controller.unlock_profile()
        self.assertTrue(unlocked.unlocked)
        self.assertIsNone(unlocked.selected_room)
        controller.select_room(RoomSelector.DIAGNOSTICS)
        controller.prepare_fixed_composer_preview()
        controller.start_retryable_document_attachment()
        self.assertIsNotNone(controller.state.composer_preview)
        self.assertIsNotNone(controller.state.attachment)
        self.assertIs(controller.session_ended, False)


if __name__ == "__main__":
    unittest.main()
