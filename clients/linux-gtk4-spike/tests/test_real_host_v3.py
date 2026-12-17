"""Headless Python/Rust integration for the isolated protocol-v3 GTK adapter."""

from __future__ import annotations

import unittest

from tests.test_real_host import _EXPECTED_STATUS, _core_host_path
from wobbegong_linux_spike.core_session_v3 import CoreSessionError, V3StdioCoreSession
from wobbegong_linux_spike.model import ContributionResource, RoomSelector
from wobbegong_linux_spike.model_v3 import (
    AttachmentMediaType,
    AttachmentStatus,
    ComposerTemplate,
    SyntheticAttachmentKind,
    SyntheticCompletion,
)


class RealStdioHostV3IntegrationTests(unittest.TestCase):
    def test_closed_v3_composer_attachment_moratoria_and_redaction(self) -> None:
        core_host = _core_host_path()
        session = V3StdioCoreSession(str(core_host), call_timeout_seconds=3.0)
        process = session._process
        try:
            self.assertEqual(process.args, [str(core_host), "--stdio-protocol-v3"])
            self.assertEqual(session.service_status(), _EXPECTED_STATUS)
            self.assertTrue(session.create_profile().profile.locked)
            self.assertEqual(
                session.approve_second_device().profile.approval, "approved"
            )
            self.assertFalse(session.unlock_profile().profile.locked)
            selected = session.select_room(RoomSelector.GENERAL)
            self.assertIs(selected.selector, RoomSelector.GENERAL)

            preview = session.composer_preview(
                ComposerTemplate.ACCESSIBILITY_CHECK,
                (
                    SyntheticAttachmentKind.IMAGE_METADATA,
                    SyntheticAttachmentKind.DOCUMENT_METADATA,
                ),
            )
            self.assertIs(preview.room, RoomSelector.GENERAL)
            self.assertIs(
                preview.template, ComposerTemplate.ACCESSIBILITY_CHECK
            )
            self.assertEqual(
                tuple(item.kind for item in preview.attachments),
                (
                    SyntheticAttachmentKind.IMAGE_METADATA,
                    SyntheticAttachmentKind.DOCUMENT_METADATA,
                ),
            )
            self.assertEqual(
                tuple(item.media_type for item in preview.attachments),
                (AttachmentMediaType.IMAGE, AttachmentMediaType.DOCUMENT),
            )
            self.assertEqual(
                tuple(item.declared_size_bytes for item in preview.attachments),
                (32_768, 65_536),
            )
            self.assertTrue(
                all(
                    item.state.status is AttachmentStatus.QUEUED
                    for item in preview.attachments
                )
            )

            image = session.start_attachment(
                SyntheticAttachmentKind.IMAGE_METADATA,
                SyntheticCompletion.SUCCEED,
            )
            self.assertIs(image.state.status, AttachmentStatus.QUEUED)
            with self.assertRaises(CoreSessionError) as raised:
                session.start_attachment(
                    SyntheticAttachmentKind.DOCUMENT_METADATA,
                    SyntheticCompletion.SUCCEED,
                )
            self.assertEqual(raised.exception.code, "AttachmentRequestPending")
            with self.assertRaises(CoreSessionError) as raised:
                session.retry_attachment()
            self.assertEqual(raised.exception.code, "RequestNotRetryable")
            self.assertFalse(session._closed)

            image = session.advance_attachment()
            self.assertEqual(image.state.progress_basis_points, 2_500)
            self.assertEqual(session.get_attachment(), image)
            image = session.cancel_attachment()
            self.assertIs(image.state.status, AttachmentStatus.CANCELLED)
            self.assertEqual(image.state.cancellation_reason, "user")
            self.assertEqual(session.get_attachment(), image)
            with self.assertRaises(CoreSessionError) as raised:
                session.cancel_attachment()
            self.assertEqual(raised.exception.code, "DuplicateTerminalResult")
            self.assertFalse(session._closed)

            document = session.start_attachment(
                SyntheticAttachmentKind.DOCUMENT_METADATA,
                SyntheticCompletion.RETRYABLE_FAILURE,
            )
            for expected in (2_500, 5_000, 7_500):
                document = session.advance_attachment()
                self.assertEqual(document.state.progress_basis_points, expected)
            document = session.advance_attachment()
            self.assertIs(document.state.status, AttachmentStatus.FAILED)
            self.assertEqual(document.state.failure_code.value, "synthetic-transient")
            self.assertTrue(document.state.retryable)
            self.assertEqual(session.get_attachment(), document)

            document = session.retry_attachment()
            self.assertIs(document.state.status, AttachmentStatus.QUEUED)
            self.assertEqual(session.get_attachment(), document)
            for _ in range(4):
                document = session.advance_attachment()
            self.assertIs(document.state.status, AttachmentStatus.READY)
            self.assertEqual(session.get_attachment(), document)

            for resource in ContributionResource:
                with self.subTest(resource=resource.value):
                    with self.assertRaises(CoreSessionError) as raised:
                        session.verify_contribution_disabled(resource)
                    self.assertEqual(raised.exception.code, "MoratoriumActive")
                    self.assertFalse(session._closed)

            session.start_attachment(
                SyntheticAttachmentKind.IMAGE_METADATA,
                SyntheticCompletion.SUCCEED,
            )
            session.advance_attachment()
            session.select_room(RoomSelector.ACCESSIBILITY)
            with self.assertRaises(CoreSessionError) as raised:
                session.get_attachment()
            self.assertEqual(raised.exception.code, "AttachmentRequestRequired")
            self.assertFalse(session._closed)

            session.start_attachment(
                SyntheticAttachmentKind.DOCUMENT_METADATA,
                SyntheticCompletion.SUCCEED,
            )
            locked = session.lock_profile()
            self.assertTrue(locked.profile.locked)
            self.assertEqual(locked.rooms, ())
            self.assertIsNone(session._selected_room)
            self.assertIsNone(session._active_attachment)
            with self.assertRaises(CoreSessionError) as raised:
                session.get_attachment()
            self.assertEqual(raised.exception.code, "ProfileLocked")
            with self.assertRaises(CoreSessionError) as raised:
                session.composer_preview(
                    ComposerTemplate.STATUS_CHECK,
                    (SyntheticAttachmentKind.IMAGE_METADATA,),
                )
            self.assertEqual(raised.exception.code, "ProfileLocked")
            self.assertFalse(session._closed)

            self.assertFalse(session.unlock_profile().profile.locked)
            with self.assertRaises(CoreSessionError) as raised:
                session.composer_preview(
                    ComposerTemplate.STATUS_CHECK,
                    (SyntheticAttachmentKind.IMAGE_METADATA,),
                )
            self.assertEqual(raised.exception.code, "RoomSelectionRequired")
            session.select_room(RoomSelector.DIAGNOSTICS)
            with self.assertRaises(CoreSessionError) as raised:
                session.get_attachment()
            self.assertEqual(raised.exception.code, "AttachmentRequestRequired")
            empty = session.composer_preview(ComposerTemplate.STATUS_CHECK, ())
            self.assertEqual(empty.attachments, ())
            self.assertIs(empty.room, RoomSelector.DIAGNOSTICS)
        finally:
            session.close()

        process.wait(timeout=1)
        self.assertIsNotNone(process.poll())
        self.assertTrue(session._closed)


if __name__ == "__main__":
    unittest.main()
