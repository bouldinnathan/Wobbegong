from __future__ import annotations

import threading
import unittest

from wobbegong_linux_spike.controller_v3 import SpikeControllerV3
from wobbegong_linux_spike.core_session import CoreSessionError
from wobbegong_linux_spike.fake_session_v3 import FakeCoreSessionV3
from wobbegong_linux_spike.model import RoomSelector
from wobbegong_linux_spike.model_v3 import (
    AttachmentStatus,
    SyntheticAttachmentKind,
)


def _ready_controller(
    session: FakeCoreSessionV3 | None = None,
) -> tuple[FakeCoreSessionV3, SpikeControllerV3]:
    selected_session = session or FakeCoreSessionV3()
    controller = SpikeControllerV3(selected_session)
    controller.initialize()
    controller.create_profile()
    controller.approve_second_device()
    controller.unlock_profile()
    controller.select_room(RoomSelector.GENERAL)
    return selected_session, controller


class _LateAttachmentFake(FakeCoreSessionV3):
    def __init__(self) -> None:
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()

    def get_attachment(self):  # type: ignore[no-untyped-def]
        attachment = self._require_attachment()
        self.started.set()
        if not self.release.wait(2):
            raise AssertionError("test did not release late response")
        return attachment


class ControllerV3Tests(unittest.TestCase):
    def test_fake_denies_second_start_and_pending_retry_without_replacement(self) -> None:
        session, controller = _ready_controller()
        try:
            original = controller.start_cancellable_image_attachment().attachment
            self.assertIsNotNone(original)
            with self.assertRaises(CoreSessionError) as raised:
                controller.start_retryable_document_attachment()
            self.assertEqual(raised.exception.code, "AttachmentRequestPending")
            self.assertEqual(controller.state.attachment, original)
            with self.assertRaises(CoreSessionError) as raised:
                controller.retry_attachment()
            self.assertEqual(raised.exception.code, "RequestNotRetryable")
            self.assertEqual(controller.state.attachment, original)
            self.assertEqual(session.calls.count("start_attachment"), 1)
            self.assertEqual(session.calls.count("retry_attachment"), 0)
        finally:
            controller.close()

    def test_fixed_preview_cancel_failure_retry_and_ready(self) -> None:
        session, controller = _ready_controller()
        try:
            preview_state = controller.prepare_fixed_composer_preview()
            preview = preview_state.composer_preview
            self.assertIsNotNone(preview)
            self.assertEqual(
                tuple(item.kind for item in preview.attachments),
                (
                    SyntheticAttachmentKind.IMAGE_METADATA,
                    SyntheticAttachmentKind.DOCUMENT_METADATA,
                ),
            )
            self.assertTrue(
                all(
                    item.state.status is AttachmentStatus.QUEUED
                    for item in preview.attachments
                )
            )

            image = controller.start_cancellable_image_attachment().attachment
            self.assertIsNotNone(image)
            self.assertEqual(image.state.status, AttachmentStatus.QUEUED)
            image = controller.advance_attachment().attachment
            self.assertIsNotNone(image)
            self.assertEqual(image.state.progress_basis_points, 2_500)
            self.assertEqual(controller.refresh_attachment().attachment, image)
            image = controller.cancel_attachment().attachment
            self.assertIsNotNone(image)
            self.assertEqual(image.state.status, AttachmentStatus.CANCELLED)

            document = controller.start_retryable_document_attachment().attachment
            for expected in (2_500, 5_000, 7_500):
                document = controller.advance_attachment().attachment
                self.assertIsNotNone(document)
                self.assertEqual(document.state.progress_basis_points, expected)
            document = controller.advance_attachment().attachment
            self.assertIsNotNone(document)
            self.assertEqual(document.state.status, AttachmentStatus.FAILED)
            self.assertTrue(document.state.retryable)

            document = controller.retry_attachment().attachment
            self.assertIsNotNone(document)
            self.assertEqual(document.state.status, AttachmentStatus.QUEUED)
            for _ in range(4):
                document = controller.advance_attachment().attachment
            self.assertIsNotNone(document)
            self.assertEqual(document.state.status, AttachmentStatus.READY)
            self.assertEqual(
                session.calls[-15:],
                [
                    "composer_preview",
                    "start_attachment",
                    "advance_attachment",
                    "get_attachment",
                    "cancel_attachment",
                    "start_attachment",
                    "advance_attachment",
                    "advance_attachment",
                    "advance_attachment",
                    "advance_attachment",
                    "retry_attachment",
                    "advance_attachment",
                    "advance_attachment",
                    "advance_attachment",
                    "advance_attachment",
                ],
            )
        finally:
            controller.close()

    def test_room_switch_lock_and_terminal_error_clear_every_v3_projection(self) -> None:
        _session, controller = _ready_controller()
        try:
            controller.prepare_fixed_composer_preview()
            controller.start_cancellable_image_attachment()
            self.assertIsNotNone(controller.state.composer_preview)
            self.assertIsNotNone(controller.state.attachment)

            switched = controller.select_room(RoomSelector.ACCESSIBILITY)
            self.assertIsNone(switched.composer_preview)
            self.assertIsNone(switched.attachment)

            controller.prepare_fixed_composer_preview()
            controller.start_retryable_document_attachment()
            redacted = controller.redact_for_lock_attempt()
            self.assertTrue(redacted.profile.locked)
            self.assertEqual(redacted.rooms, ())
            self.assertIsNone(redacted.selected_room)
            self.assertIsNone(redacted.composer_preview)
            self.assertIsNone(redacted.attachment)

            terminal = controller.record_safe_error("CoreTimeout")
            self.assertTrue(terminal.profile.locked)
            self.assertIsNone(terminal.composer_preview)
            self.assertIsNone(terminal.attachment)
        finally:
            controller.close()

    def test_lock_reunlock_requires_fresh_selection_and_request(self) -> None:
        session, controller = _ready_controller()
        try:
            controller.start_cancellable_image_attachment()
            locked = controller.lock_profile()
            self.assertTrue(locked.profile.locked)
            self.assertIsNone(session._selected_room)
            self.assertIsNone(locked.composer_preview)
            self.assertIsNone(locked.attachment)

            post_lock = controller.refresh_attachment()
            self.assertTrue(post_lock.profile.locked)
            self.assertIsNone(post_lock.attachment)
            self.assertIn("ProfileLocked", post_lock.notice)

            unlocked = controller.unlock_profile()
            self.assertTrue(unlocked.unlocked)
            self.assertIsNone(unlocked.selected_room)
            with self.assertRaises(CoreSessionError) as raised:
                controller.prepare_fixed_composer_preview()
            self.assertEqual(raised.exception.code, "RoomSelectionRequired")
            controller.select_room(RoomSelector.DIAGNOSTICS)
            with self.assertRaises(CoreSessionError) as raised:
                controller.refresh_attachment()
            self.assertEqual(raised.exception.code, "AttachmentRequestRequired")
        finally:
            controller.close()

    def test_close_redacts_and_discards_a_late_successful_worker_commit(self) -> None:
        session = _LateAttachmentFake()
        _session, controller = _ready_controller(session)
        controller.start_cancellable_image_attachment()
        returned = []

        def worker() -> None:
            returned.append(controller.refresh_attachment())

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(session.started.wait(1))
        controller.close()
        session.release.set()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(returned), 1)
        self.assertTrue(returned[0].profile.locked)
        self.assertEqual(returned[0].rooms, ())
        self.assertIsNone(returned[0].composer_preview)
        self.assertIsNone(returned[0].attachment)
        self.assertIsNone(controller.state.composer_preview)
        self.assertIsNone(controller.state.attachment)
        self.assertIn("discarded", controller.state.notice)

    def test_close_and_lock_epoch_completion_are_idempotent(self) -> None:
        _session, controller = _ready_controller()
        controller.prepare_fixed_composer_preview()
        epoch = controller.begin_async_action()
        controller.redact_for_lock_attempt()
        self.assertFalse(controller.complete_async_action(epoch))
        self.assertIsNone(controller.state.composer_preview)
        controller.close()
        controller.close()
        self.assertIsNone(controller.state.attachment)
        with self.assertRaises(CoreSessionError) as raised:
            controller.begin_async_action()
        self.assertEqual(raised.exception.code, "SessionClosed")


if __name__ == "__main__":
    unittest.main()
