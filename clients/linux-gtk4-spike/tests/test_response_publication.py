from __future__ import annotations

import threading
import unittest
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from wobbegong_linux_spike.controller_v3 import SpikeControllerV3
from wobbegong_linux_spike.core_session import CoreSessionError
from wobbegong_linux_spike.fake_session_v3 import FakeCoreSessionV3
from wobbegong_linux_spike.model import RoomSelector, SearchTerm
from wobbegong_linux_spike.model_v3 import AttachmentStatus


class _ControlledSession(FakeCoreSessionV3):
    """Pause only an explicitly armed fake response, after its core effect."""

    def __init__(self) -> None:
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()
        self.operation: str | None = None
        self.error_code: str | None = None

    def _pause(self, operation: str) -> None:
        if self.operation != operation:
            return
        self.started.set()
        if not self.release.wait(5):
            raise AssertionError("controlled response was not released")
        if self.error_code is not None:
            raise CoreSessionError(self.error_code, "fixed synthetic worker error")

    def select_room(self, selector):  # type: ignore[no-untyped-def]
        selected = super().select_room(selector)
        self._pause("select_room")
        return selected

    def get_attachment(self):  # type: ignore[no-untyped-def]
        attachment = super().get_attachment()
        self._pause("get_attachment")
        return attachment

    def advance_attachment(self):  # type: ignore[no-untyped-def]
        attachment = super().advance_attachment()
        self._pause("advance_attachment")
        return attachment


class _Worker:
    def __init__(self, action: Callable[[], object]) -> None:
        self.results: list[object] = []
        self.errors: list[BaseException] = []

        def run() -> None:
            try:
                self.results.append(action())
            except BaseException as error:
                self.errors.append(error)

        self.thread = threading.Thread(target=run, daemon=True)


class ResponsePublicationTests(unittest.TestCase):
    def test_worker_invalidated_before_dispatch_never_invokes_action(self) -> None:
        session, controller = self.ready()
        old = controller.begin_async_action()
        controller.redact_for_lock_attempt()
        controller.lock_profile()
        controller.unlock_profile()
        fresh, calls = controller.state, list(session.calls)
        invoked = []
        self.assertFalse(controller.run_async_action(old, lambda: invoked.append(True)))
        self.assertEqual(invoked, [])
        self.assertEqual(session.calls, calls)
        self.assertIs(controller.state, fresh)
        self.assertFalse(controller.complete_async_action(old))

    def test_invalidation_between_worker_admission_and_core_call_is_bound(self) -> None:
        session, controller = self.ready()
        ticket = controller.begin_async_action()
        entered, release = threading.Event(), threading.Event()

        def delayed() -> None:
            entered.set()
            if not release.wait(3):
                raise AssertionError("delayed dispatch was not released")
            controller.prepare_fixed_composer_preview()

        worker = _Worker(lambda: controller.run_async_action(ticket, delayed))
        worker.thread.start()
        try:
            self.assertTrue(entered.wait(2))
            controller.redact_for_lock_attempt()
            controller.lock_profile()
            controller.unlock_profile()
            controller.select_room(RoomSelector.DIAGNOSTICS)
            fresh, calls = controller.state, list(session.calls)
            release.set()
            worker.thread.join(3)
            self.assertFalse(worker.thread.is_alive())
            self.assertEqual(len(worker.errors), 1)
            self.assertEqual(worker.errors[0].code, "ActionInvalidated")
            self.assertEqual(session.calls, calls)
            self.assertIs(controller.state, fresh)
            self.assertFalse(controller.complete_async_action(ticket, "ActionInvalidated"))
        finally:
            release.set()
            worker.thread.join(3)
            self.assertFalse(worker.thread.is_alive())

    def test_async_dispatch_is_one_use_and_still_requires_ui_acceptance(self) -> None:
        session, controller = self.ready()
        before = controller.state
        ticket = controller.begin_async_action()
        self.assertTrue(controller.run_async_action(ticket, controller.prepare_fixed_composer_preview))
        self.assertIs(controller.state, before)
        calls = list(session.calls)
        self.assertFalse(controller.run_async_action(ticket, controller.prepare_fixed_composer_preview))
        self.assertEqual(session.calls, calls)
        self.assertTrue(controller.complete_async_action(ticket))
        self.assertIsNotNone(controller.state.composer_preview)

    def ready(
        self, session: FakeCoreSessionV3 | None = None
    ) -> tuple[FakeCoreSessionV3, SpikeControllerV3]:
        session = session if session is not None else FakeCoreSessionV3()
        controller = SpikeControllerV3(session)
        self.addCleanup(controller.close)
        controller.initialize()
        controller.create_profile()
        controller.approve_second_device()
        controller.unlock_profile()
        controller.select_room(RoomSelector.GENERAL)
        return session, controller

    @contextmanager
    def running(
        self, session: _ControlledSession, action: Callable[[], object]
    ) -> Iterator[_Worker]:
        worker = _Worker(action)
        worker.thread.start()
        try:
            self.assertTrue(session.started.wait(2), "worker did not reach fixed barrier")
            yield worker
        finally:
            session.release.set()
            worker.thread.join(3)
            self.assertFalse(worker.thread.is_alive(), "owned worker did not stop")

    def finish(self, session: _ControlledSession, worker: _Worker) -> None:
        session.release.set()
        worker.thread.join(3)
        self.assertFalse(worker.thread.is_alive(), "owned worker did not stop")

    def assert_code(self, code: str, action: Callable[[], object]) -> None:
        with self.assertRaises(CoreSessionError) as raised:
            action()
        self.assertEqual(raised.exception.code, code)

    def assert_content_free(self, controller: SpikeControllerV3) -> None:
        state = controller.state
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

    def populate(self, controller: SpikeControllerV3) -> None:
        controller.load_timeline_page()
        controller.search_room(next(iter(SearchTerm)))
        controller.prepare_fixed_composer_preview()
        controller.start_cancellable_image_attachment()
        self.assertTrue(controller.state.timeline)
        self.assertTrue(controller.state.search_results)
        self.assertIsNotNone(controller.state.composer_preview)
        self.assertIsNotNone(controller.state.attachment)

    def test_valid_callback_publishes_once_without_worker_return_leak(self) -> None:
        session, controller = self.ready()
        before = controller.state
        ticket = controller.begin_async_action()
        self.assertNotIsInstance(ticket, (int, str, bytes, tuple))
        returned = controller.start_cancellable_image_attachment()
        self.assertIs(returned, before)
        self.assertIs(controller.state, before)
        self.assertEqual(session.calls.count("start_attachment"), 1)
        self.assertTrue(controller.complete_async_action(ticket))
        published = controller.state
        self.assertIsNot(published, before)
        self.assertEqual(published.attachment.state.status, AttachmentStatus.QUEUED)
        self.assertFalse(controller.complete_async_action(ticket))
        self.assertFalse(controller.complete_async_action(ticket, "CoreTimeout"))
        self.assertIs(controller.state, published)
        self.assertTrue(controller.state.unlocked)

    def test_foreign_and_duplicate_callbacks_do_not_consume_other_owner(self) -> None:
        _first_session, first = self.ready()
        _second_session, second = self.ready()
        first_before, second_before = first.state, second.state
        first_ticket, second_ticket = first.begin_async_action(), second.begin_async_action()
        self.assertIsNot(first_ticket, second_ticket)
        first.prepare_fixed_composer_preview()
        second.start_cancellable_image_attachment()
        self.assertFalse(first.complete_async_action(second_ticket, "CoreTimeout"))
        self.assertFalse(second.complete_async_action(first_ticket))
        self.assertIs(first.state, first_before)
        self.assertIs(second.state, second_before)
        self.assertTrue(first.complete_async_action(first_ticket))
        self.assertTrue(second.complete_async_action(second_ticket))
        self.assertIsNotNone(first.state.composer_preview)
        self.assertIsNone(first.state.attachment)
        self.assertIsNotNone(second.state.attachment)
        self.assertIsNone(second.state.composer_preview)

    def test_invalid_idle_callbacks_neither_publish_nor_close_controller(self) -> None:
        for invalid in (None, 0, 1, "ticket", object()):
            with self.subTest(ticket_type=type(invalid).__name__):
                session, controller = self.ready()
                before, calls = controller.state, list(session.calls)
                self.assertFalse(controller.complete_async_action(invalid))
                self.assertIs(controller.state, before)
                self.assertEqual(session.calls, calls)
                controller.prepare_fixed_composer_preview()
                self.assertIsNotNone(controller.state.composer_preview)

    def test_reserved_and_ready_slots_refuse_second_action_until_completion(self) -> None:
        session, controller = self.ready()
        before, calls = controller.state, list(session.calls)
        ticket = controller.begin_async_action()
        self.assert_code("SessionBusy", controller.begin_async_action)
        self.assertEqual(session.calls, calls)
        self.assertIs(controller.state, before)
        controller.start_cancellable_image_attachment()
        calls = list(session.calls)
        self.assert_code("SessionBusy", controller.begin_async_action)
        self.assert_code("SessionBusy", controller.advance_attachment)
        self.assertEqual(session.calls, calls)
        self.assertIs(controller.state, before)
        self.assertTrue(controller.complete_async_action(ticket))
        next_ticket = controller.begin_async_action()
        self.assertIsNot(next_ticket, ticket)
        controller.advance_attachment()
        self.assertTrue(controller.complete_async_action(next_ticket))
        self.assertEqual(controller.state.attachment.state.progress_basis_points, 2_500)

    def test_wrong_thread_callback_preserves_slot_for_its_exact_owner(self) -> None:
        _session, controller = self.ready()
        before = controller.state
        ticket = controller.begin_async_action()
        controller.start_cancellable_image_attachment()
        worker = _Worker(lambda: controller.complete_async_action(ticket, "CoreTimeout"))
        worker.thread.start()
        try:
            worker.thread.join(3)
            self.assertFalse(worker.thread.is_alive(), "completion worker did not stop")
            self.assertEqual(worker.errors, [])
            self.assertEqual(worker.results, [False])
            self.assertIs(controller.state, before)
            self.assert_code("SessionBusy", controller.begin_async_action)
            self.assertTrue(controller.complete_async_action(ticket))
            self.assertIsNotNone(controller.state.attachment)
            self.assertTrue(controller.state.unlocked)
        finally:
            worker.thread.join(3)
            self.assertFalse(worker.thread.is_alive(), "completion worker did not stop")

    def test_none_callback_does_not_consume_a_valid_ready_slot(self) -> None:
        _session, controller = self.ready()
        before = controller.state
        ticket = controller.begin_async_action()
        controller.prepare_fixed_composer_preview()
        self.assertFalse(controller.complete_async_action(None, "CoreTimeout"))
        self.assertIs(controller.state, before)
        self.assertTrue(controller.complete_async_action(ticket))
        self.assertIsNotNone(controller.state.composer_preview)

    def test_running_action_rejects_overlap_and_premature_completion(self) -> None:
        session = _ControlledSession()
        _, controller = self.ready(session)
        controller.start_cancellable_image_attachment()
        before = controller.state
        ticket = controller.begin_async_action()
        session.operation = "advance_attachment"
        with self.running(session, controller.advance_attachment) as worker:
            calls = list(session.calls)
            self.assert_code("SessionBusy", controller.begin_async_action)
            self.assert_code("SessionBusy", controller.cancel_attachment)
            self.assert_code("SessionBusy", controller.initialize)
            self.assertFalse(controller.complete_async_action(ticket))
            self.assertEqual(session.calls, calls)
            self.assertIs(controller.state, before)
            self.finish(session, worker)
            self.assertEqual(worker.errors, [])
            self.assertEqual(worker.results, [before])
            self.assertIs(controller.state, before)
            self.assertTrue(controller.complete_async_action(ticket))
            self.assertEqual(controller.state.attachment.state.progress_basis_points, 2_500)

    def test_nested_external_action_cannot_dispatch_second_core_call(self) -> None:
        class ReentrantSession(FakeCoreSessionV3):
            callback: Callable[[], None] | None = None

            def get_attachment(self):  # type: ignore[no-untyped-def]
                if self.callback is not None:
                    self.callback()
                return super().get_attachment()

        session = ReentrantSession()
        _, controller = self.ready(session)
        controller.start_cancellable_image_attachment()
        session.callback = lambda: self.assert_code("SessionBusy", controller.advance_attachment)
        ticket = controller.begin_async_action()
        controller.refresh_attachment()
        self.assertTrue(controller.complete_async_action(ticket))
        self.assertEqual(session.calls.count("get_attachment"), 1)
        self.assertEqual(session.calls.count("advance_attachment"), 0)

    def test_slow_room_selection_exposes_no_partial_or_ready_projection(self) -> None:
        session = _ControlledSession()
        _, controller = self.ready(session)
        self.populate(controller)
        before = controller.state
        ticket = controller.begin_async_action()
        session.operation = "select_room"
        with self.running(session, lambda: controller.select_room(RoomSelector.ACCESSIBILITY)) as worker:
            self.assertIs(session._selected_room, RoomSelector.ACCESSIBILITY)
            self.assertIs(controller.state, before)
            self.assertIs(controller.state.selected_room.selector, RoomSelector.GENERAL)
            self.finish(session, worker)
            self.assertEqual(worker.errors, [])
            self.assertEqual(worker.results, [before])
            self.assertIs(controller.state, before)
            self.assertTrue(controller.complete_async_action(ticket))
        self.assertIs(controller.state.selected_room.selector, RoomSelector.ACCESSIBILITY)
        self.assertEqual(controller.state.timeline, ())
        self.assertEqual(controller.state.search_results, ())
        self.assertIsNone(controller.state.composer_preview)
        self.assertIsNone(controller.state.attachment)

    def test_lock_discards_running_room_selection_and_its_return_value(self) -> None:
        session = _ControlledSession()
        _, controller = self.ready(session)
        self.populate(controller)
        ticket = controller.begin_async_action()
        session.operation = "select_room"
        with self.running(session, lambda: controller.select_room(RoomSelector.ACCESSIBILITY)) as worker:
            controller.redact_for_lock_attempt()
            self.assert_content_free(controller)
            redacted = controller.state
            self.assertFalse(controller.complete_async_action(ticket))
            self.finish(session, worker)
            self.assertEqual(worker.errors, [])
            self.assertEqual(worker.results, [redacted])
            self.assertFalse(controller.complete_async_action(ticket))
            self.assertIs(controller.state, redacted)
        controller.lock_profile()
        self.assert_content_free(controller)

    def test_ready_old_success_and_error_cannot_erase_fresh_unlock_state(self) -> None:
        session, controller = self.ready()
        self.populate(controller)
        old_ticket = controller.begin_async_action()
        controller.advance_attachment()
        controller.redact_for_lock_attempt()
        self.assert_content_free(controller)
        controller.lock_profile()
        controller.unlock_profile()
        controller.select_room(RoomSelector.DIAGNOSTICS)
        controller.prepare_fixed_composer_preview()
        controller.start_retryable_document_attachment()
        fresh = controller.state
        calls = list(session.calls)
        for error in (None, "InvalidState", "CoreTimeout", "untrusted/private/text"):
            with self.subTest(error=error):
                self.assertFalse(controller.complete_async_action(old_ticket, error))
                self.assertIs(controller.state, fresh)
                self.assertEqual(session.calls, calls)
        self.assertTrue(controller.state.unlocked)
        self.assertIs(controller.state.selected_room.selector, RoomSelector.DIAGNOSTICS)

    def test_late_nonterminal_error_after_lock_does_not_erase_new_state(self) -> None:
        session = _ControlledSession()
        _, controller = self.ready(session)
        self.populate(controller)
        ticket = controller.begin_async_action()
        session.operation, session.error_code = "get_attachment", "InvalidState"
        with self.running(session, controller.refresh_attachment) as worker:
            controller.redact_for_lock_attempt()
            self.finish(session, worker)
            self.assertEqual(len(worker.errors), 1)
            self.assertIsInstance(worker.errors[0], CoreSessionError)
            self.assertEqual(worker.errors[0].code, "InvalidState")
            self.assertEqual(worker.results, [])
            self.assert_content_free(controller)
        controller.lock_profile()
        controller.unlock_profile()
        controller.select_room(RoomSelector.ACCESSIBILITY)
        controller.prepare_fixed_composer_preview()
        fresh = controller.state
        self.assertFalse(controller.complete_async_action(ticket, "InvalidState"))
        self.assertIs(controller.state, fresh)

    def test_close_discards_late_success_and_error_and_permanently_refuses(self) -> None:
        for error in (None, "InvalidState", "CoreTimeout"):
            with self.subTest(error=error):
                session = _ControlledSession()
                _, controller = self.ready(session)
                self.populate(controller)
                ticket = controller.begin_async_action()
                session.operation, session.error_code = "get_attachment", error
                with self.running(session, controller.refresh_attachment) as worker:
                    controller.close()
                    self.assert_content_free(controller)
                    closed_state = controller.state
                    self.finish(session, worker)
                    if error is None:
                        self.assertEqual(worker.errors, [])
                        self.assertEqual(worker.results, [closed_state])
                    else:
                        self.assertEqual(worker.results, [])
                        self.assertEqual(len(worker.errors), 1)
                        self.assertEqual(worker.errors[0].code, error)
                    self.assertFalse(controller.complete_async_action(ticket, error))
                    self.assertIs(controller.state, closed_state)
                calls = list(session.calls)
                self.assert_code("SessionClosed", controller.begin_async_action)
                self.assert_code("SessionClosed", controller.unlock_profile)
                self.assert_code("SessionClosed", controller.refresh_attachment)
                self.assertEqual(session.calls, calls)
                controller.close()
                self.assertIs(controller.state, closed_state)

    def test_nonterminal_error_notice_is_published_only_by_owned_callback(self) -> None:
        session, controller = self.ready()
        controller.start_cancellable_image_attachment()
        before = controller.state
        ticket = controller.begin_async_action()
        self.assert_code("RequestNotRetryable", controller.retry_attachment)
        self.assertIs(controller.state, before)
        self.assertTrue(controller.complete_async_action(ticket, "RequestNotRetryable"))
        self.assertEqual(controller.state.attachment, before.attachment)
        self.assertIn("RequestNotRetryable", controller.state.notice)
        self.assertTrue(controller.state.unlocked)
        self.assertEqual(session.calls.count("retry_attachment"), 0)
        controller.advance_attachment()
        self.assertEqual(controller.state.attachment.state.progress_basis_points, 2_500)

    def test_terminal_owned_error_fences_and_redacts_without_raw_error_echo(self) -> None:
        for error in ("CoreTimeout", "CoreUnavailable", "ProtocolViolation", "SessionClosed", "not/a/safe/code"):
            with self.subTest(error=error):
                session, controller = self.ready()
                self.populate(controller)
                ticket = controller.begin_async_action()
                controller.advance_attachment()
                self.assertFalse(controller.complete_async_action(ticket, error))
                self.assert_content_free(controller)
                calls = list(session.calls)
                self.assert_code("SessionClosed", controller.begin_async_action)
                self.assert_code("SessionClosed", controller.unlock_profile)
                self.assertEqual(session.calls, calls)
                if "/" in error:
                    self.assertNotIn(error, controller.state.notice)
                    self.assertIn("Failure", controller.state.notice)

    def test_actual_terminal_worker_error_fences_even_after_lock_invalidation(self) -> None:
        session = _ControlledSession()
        _, controller = self.ready(session)
        self.populate(controller)
        ticket = controller.begin_async_action()
        session.operation, session.error_code = "get_attachment", "CoreUnavailable"
        with self.running(session, controller.refresh_attachment) as worker:
            controller.redact_for_lock_attempt()
            self.finish(session, worker)
            self.assertEqual(len(worker.errors), 1)
            self.assertEqual(worker.errors[0].code, "CoreUnavailable")
            self.assert_content_free(controller)
            self.assertFalse(controller.complete_async_action(ticket, "CoreUnavailable"))
        calls = list(session.calls)
        self.assert_code("SessionClosed", controller.lock_profile)
        self.assert_code("SessionClosed", controller.begin_async_action)
        self.assertEqual(session.calls, calls)

    def test_out_of_band_terminal_error_discards_ready_callback_permanently(self) -> None:
        session, controller = self.ready()
        self.populate(controller)
        ticket = controller.begin_async_action()
        controller.advance_attachment()
        controller.record_safe_error("CoreTimeout")
        self.assert_content_free(controller)
        terminal = controller.state
        self.assertFalse(controller.complete_async_action(ticket))
        self.assertIs(controller.state, terminal)
        calls = list(session.calls)
        self.assert_code("SessionClosed", controller.unlock_profile)
        self.assertEqual(session.calls, calls)

    def test_profile_locked_error_invalidates_ready_work_without_implicit_unlock(self) -> None:
        session, controller = self.ready()
        self.populate(controller)
        ticket = controller.begin_async_action()
        controller.advance_attachment()
        calls = list(session.calls)
        controller.record_safe_error("ProfileLocked")
        self.assert_content_free(controller)
        redacted = controller.state
        self.assertFalse(controller.complete_async_action(ticket))
        self.assertFalse(controller.complete_async_action(ticket, "CoreTimeout"))
        self.assertIs(controller.state, redacted)
        self.assertEqual(session.calls, calls)
        controller.lock_profile()
        controller.unlock_profile()
        self.assertTrue(controller.state.unlocked)
        self.assertIsNone(controller.state.selected_room)
        self.assertIsNone(controller.state.attachment)

    def test_legacy_sequential_workflow_needs_no_publication_ticket(self) -> None:
        session, controller = self.ready()
        self.populate(controller)
        self.assertEqual(controller.advance_attachment().attachment.state.progress_basis_points, 2_500)
        self.assertEqual(controller.cancel_attachment().attachment.state.status, AttachmentStatus.CANCELLED)
        controller.start_retryable_document_attachment()
        for _ in range(4):
            controller.advance_attachment()
        self.assertEqual(controller.state.attachment.state.status, AttachmentStatus.FAILED)
        self.assertTrue(controller.state.attachment.state.retryable)
        controller.retry_attachment()
        for _ in range(4):
            controller.advance_attachment()
        self.assertEqual(controller.state.attachment.state.status, AttachmentStatus.READY)
        self.assertEqual(session.calls.count("retry_attachment"), 1)
        controller.select_room(RoomSelector.DIAGNOSTICS)
        self.assertIsNone(controller.state.attachment)
        controller.lock_profile()
        self.assert_content_free(controller)
        controller.unlock_profile()
        self.assertTrue(controller.state.unlocked)
        self.assertIsNone(controller.state.selected_room)
        self.assertIsNone(controller.state.attachment)


if __name__ == "__main__":
    unittest.main()
