"""Command-line entry point for the experimental Linux GTK4 spike."""

from __future__ import annotations

import argparse
import json

from .application import check_runtime, run_gui
from .controller_v3 import SpikeControllerV3
from .core_session_v3 import (
    DEFAULT_CORE_HOST,
    CoreSessionError,
    validate_core_host_override,
)
from .fake_session_v3 import FakeCoreSessionV3
from .model import ContributionResource, RoomSelector, SearchTerm
from .model_v3 import AttachmentStatus


def headless_self_test() -> int:
    """Exercise state transitions and moratorium denial without importing GTK."""

    session = FakeCoreSessionV3()
    controller = SpikeControllerV3(session)
    try:
        initial = controller.initialize()
        assert initial.status is not None
        assert initial.status.local_only
        assert not initial.status.network_io_available
        assert not initial.status.platform_supported

        created = controller.create_profile()
        assert created.profile is not None and created.profile.locked
        assert not created.rooms and not created.timeline and not created.contributions

        approved = controller.approve_second_device()
        assert approved.profile is not None
        assert approved.profile.approval == "approved"

        unlocked = controller.unlock_profile()
        assert unlocked.unlocked
        assert len(unlocked.rooms) == 3
        assert not unlocked.timeline
        assert len(unlocked.contributions) == 3
        assert all(not setting.enabled for setting in unlocked.contributions)

        selected = controller.select_room(RoomSelector.GENERAL)
        assert selected.selected_room is not None
        assert selected.selected_room.selector is RoomSelector.GENERAL

        first_page = controller.load_timeline_page()
        assert len(first_page.timeline) == 64
        assert first_page.timeline_start == 0
        assert first_page.timeline_next_start == 64
        second_page = controller.load_next_timeline_page()
        assert len(second_page.timeline) == 64
        assert second_page.timeline_start == 64

        searched = controller.search_room(SearchTerm.ATTACHMENT)
        assert len(searched.search_results) == 20
        assert all(item.kind == "attachment" for item in searched.search_results)

        read = controller.mark_selected_room_read()
        assert read.selected_room is not None
        assert read.selected_room.unread_count == 0
        assert read.total_unread == 2

        preview = controller.prepare_fixed_composer_preview()
        assert preview.composer_preview is not None
        assert len(preview.composer_preview.attachments) == 2

        image = controller.start_cancellable_image_attachment()
        assert image.attachment is not None
        assert image.attachment.state.status is AttachmentStatus.QUEUED
        progressed = controller.advance_attachment()
        assert progressed.attachment is not None
        assert progressed.attachment.state.progress_basis_points == 2_500
        cancelled = controller.cancel_attachment()
        assert cancelled.attachment is not None
        assert cancelled.attachment.state.status is AttachmentStatus.CANCELLED

        document = controller.start_retryable_document_attachment()
        assert document.attachment is not None
        for _ in range(4):
            document = controller.advance_attachment()
        assert document.attachment is not None
        assert document.attachment.state.status is AttachmentStatus.FAILED
        retried = controller.retry_attachment()
        assert retried.attachment is not None
        assert retried.attachment.state.status is AttachmentStatus.QUEUED
        for _ in range(4):
            retried = controller.advance_attachment()
        assert retried.attachment is not None
        assert retried.attachment.state.status is AttachmentStatus.READY

        denied = controller.verify_contribution_disabled(ContributionResource.STORAGE)
        assert "MoratoriumActive" in denied.notice
        assert session.verified_resources == [ContributionResource.STORAGE]

        locked = controller.lock_profile()
        assert locked.profile is not None and locked.profile.locked
        assert not locked.rooms and not locked.timeline and not locked.contributions
        assert locked.composer_preview is None and locked.attachment is None
        post_lock = controller.load_timeline_page()
        assert post_lock.profile is not None and post_lock.profile.locked
        assert not post_lock.rooms and not post_lock.timeline
    finally:
        controller.close()
    print(
        json.dumps(
            {
                "gtk_imported": False,
                "local_synthetic_only": True,
                "moratoria_active": True,
                "passed": True,
                "platform_supported": False,
            },
            sort_keys=True,
        )
    )
    return 0


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the experimental local-only Linux GTK4 control shell."
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--check-runtime",
        action="store_true",
        help="import/version-check GTK without opening a display",
    )
    modes.add_argument(
        "--headless-self-test",
        action="store_true",
        help="exercise the fake core without importing GTK",
    )
    parser.add_argument(
        "--core-host",
        default=DEFAULT_CORE_HOST,
        metavar="ABSOLUTE_PATH",
        help="absolute stdio core-host path (GUI mode only)",
    )
    parsed = parser.parse_args(arguments)
    try:
        core_host = validate_core_host_override(parsed.core_host)
    except CoreSessionError as error:
        parser.error(error.safe_message)
    if parsed.check_runtime:
        return check_runtime()
    if parsed.headless_self_test:
        return headless_self_test()
    return run_gui(core_host)


if __name__ == "__main__":
    raise SystemExit(main())
