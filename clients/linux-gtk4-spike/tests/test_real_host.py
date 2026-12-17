"""Headless Python/Rust boundary test for the actual stdio core host.

Run this gate from the repository root after building the host::

    cargo build -p wobbegong-client-core-stdio-host --locked
    WOBBEGONG_CORE_HOST="$PWD/target/debug/wobbegong-client-core-host" \
      PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
      -s clients/linux-gtk4-spike/tests -t clients/linux-gtk4-spike \
      -p 'test_real_host.py' -v

The test has no GTK, display, network, or later-platform dependency.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path

from wobbegong_linux_spike.core_session import (
    COMMUNITY_TITLE,
    CONTRIBUTION_EXPLANATIONS,
    RECOVERY_WARNING,
    ROOM_TITLES,
    TIMELINE_KINDS,
    TIMELINE_LABELS,
    CoreSessionError,
    StdioCoreSession,
)
from wobbegong_linux_spike.model import (
    ContributionResource,
    RoomSelector,
    SearchTerm,
    ServiceStatus,
)


_CORE_HOST_ENV = "WOBBEGONG_CORE_HOST"
_EXPECTED_STATUS = ServiceStatus(
    experimental_linux_spike=True,
    local_only=True,
    network_io_available=False,
    stable_projection=False,
    platform_supported=False,
)


def _core_host_path() -> Path:
    configured = os.environ.get(_CORE_HOST_ENV)
    if configured is not None:
        candidate = Path(configured)
        if not candidate.is_absolute():
            raise AssertionError(f"{_CORE_HOST_ENV} must be an absolute path")
    else:
        repository = Path(__file__).resolve().parents[3]
        candidate = repository / "target" / "debug" / "wobbegong-client-core-host"
        if not candidate.exists():
            raise unittest.SkipTest(
                f"set {_CORE_HOST_ENV} to an explicitly built core-host binary"
            )

    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise AssertionError(f"configured core host is unavailable: {error}") from error
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise AssertionError("configured core host is not an executable file")
    return resolved


class RealStdioHostIntegrationTests(unittest.TestCase):
    """Exercise the fixed v2 shell contract against the compiled Rust process."""

    def test_full_synthetic_lifecycle_moratoria_redaction_and_shutdown(self) -> None:
        core_host = _core_host_path()
        session = StdioCoreSession(
            str(core_host),
            call_timeout_seconds=3.0,
        )
        process = session._process
        try:
            self.assertEqual(
                process.args,
                [str(core_host), "--stdio-protocol-v2"],
            )
            status = session.service_status()
            self.assertEqual(status, _EXPECTED_STATUS)

            created = session.create_profile()
            self.assertEqual(created.status, _EXPECTED_STATUS)
            self.assertTrue(created.profile.locked)
            self.assertEqual(created.profile.approval, "pending")
            self.assertEqual(created.profile.recovery_warning, RECOVERY_WARNING)
            self.assertEqual(created.community_title, "")
            self.assertEqual(created.rooms, ())
            self.assertEqual(created.timeline, ())
            self.assertEqual(created.contributions, ())

            approved = session.approve_second_device()
            self.assertEqual(approved.status, _EXPECTED_STATUS)
            self.assertTrue(approved.profile.locked)
            self.assertEqual(approved.profile.approval, "approved")
            self.assertEqual(approved.rooms, ())
            self.assertEqual(approved.timeline, ())
            self.assertEqual(approved.contributions, ())

            unlocked = session.unlock_profile()
            self.assertEqual(unlocked.status, _EXPECTED_STATUS)
            self.assertFalse(unlocked.profile.locked)
            self.assertEqual(unlocked.profile.approval, "approved")
            self.assertEqual(unlocked.community_title, COMMUNITY_TITLE)
            self.assertEqual(
                tuple((room.title, room.unread_count) for room in unlocked.rooms),
                tuple(zip(ROOM_TITLES, (5, 2, 0), strict=True)),
            )
            self.assertEqual(unlocked.timeline_total, 10_000)
            self.assertEqual(
                tuple(
                    (item.ordinal, item.kind, item.accessible_label)
                    for item in unlocked.timeline
                ),
                tuple(
                    (ordinal, kind, TIMELINE_LABELS[kind])
                    for ordinal, kind in enumerate(TIMELINE_KINDS)
                ),
            )
            self.assertEqual(
                tuple(setting.resource for setting in unlocked.contributions),
                tuple(ContributionResource),
            )
            self.assertTrue(
                all(not setting.enabled for setting in unlocked.contributions)
            )
            self.assertEqual(
                tuple(setting.explanation for setting in unlocked.contributions),
                tuple(
                    CONTRIBUTION_EXPLANATIONS[resource]
                    for resource in ContributionResource
                ),
            )

            selected = session.select_room(RoomSelector.GENERAL)
            self.assertIs(selected.selector, RoomSelector.GENERAL)
            self.assertEqual(selected.title, "Synthetic general")
            self.assertEqual(selected.unread_count, 5)

            first_page = session.timeline_page(0, 64)
            self.assertTrue(first_page.has_more)
            self.assertEqual(first_page.next_start, 64)
            self.assertEqual(first_page.total_items, 10_000)
            self.assertEqual(len(first_page.items), 64)
            self.assertEqual(
                (first_page.items[0].ordinal, first_page.items[-1].ordinal),
                (0, 63),
            )

            second_page = session.timeline_page(64, 64)
            self.assertEqual(second_page.next_start, 128)
            self.assertEqual(
                (second_page.items[0].ordinal, second_page.items[-1].ordinal),
                (64, 127),
            )

            search = session.search_room(SearchTerm.ATTACHMENT, 20)
            self.assertTrue(search.truncated)
            self.assertEqual(len(search.items), 20)
            self.assertEqual(
                (search.items[0].ordinal, search.items[-1].ordinal),
                (1, 58),
            )
            self.assertTrue(all(item.kind == "attachment" for item in search.items))

            unread = session.mark_room_read()
            self.assertEqual(
                tuple(room.unread_count for room in unread.rooms),
                (0, 2, 0),
            )
            self.assertEqual(unread.total_unread, 2)

            for resource in ContributionResource:
                with self.subTest(resource=resource.value):
                    with self.assertRaises(CoreSessionError) as raised:
                        session.verify_contribution_disabled(resource)
                    # The decoder yields this code only for the exact wire value
                    # {"code":"MoratoriumActive","moratorium":"both"}.
                    self.assertEqual(raised.exception.code, "MoratoriumActive")
                    self.assertEqual(
                        raised.exception.safe_message,
                        "Both independent moratoria remain active.",
                    )
                    self.assertFalse(session._closed)

            locked = session.lock_profile()
            self.assertEqual(locked.status, _EXPECTED_STATUS)
            self.assertTrue(locked.profile.locked)
            self.assertEqual(locked.profile.approval, "approved")
            self.assertEqual(locked.community_title, "")
            self.assertEqual(locked.rooms, ())
            self.assertEqual(locked.timeline, ())
            self.assertEqual(locked.timeline_total, 0)
            self.assertEqual(locked.contributions, ())

            with self.assertRaises(CoreSessionError) as raised:
                session.timeline_page(0, 64)
            self.assertEqual(raised.exception.code, "ProfileLocked")
            self.assertFalse(session._closed)

            reunlocked = session.unlock_profile()
            self.assertFalse(reunlocked.profile.locked)
            self.assertIsNone(session._selected_room)
            with self.assertRaises(CoreSessionError) as raised:
                session.timeline_page(0, 64)
            self.assertEqual(raised.exception.code, "RoomSelectionRequired")
            self.assertFalse(session._closed)

            freshly_selected = session.select_room(RoomSelector.ACCESSIBILITY)
            self.assertIs(
                freshly_selected.selector, RoomSelector.ACCESSIBILITY
            )
            fresh_page = session.timeline_page(0, 64)
            self.assertEqual(
                (fresh_page.items[0].ordinal, fresh_page.next_start),
                (0, 64),
            )
        finally:
            session.close()

        process.wait(timeout=1.0)
        self.assertIsNotNone(process.poll())
        self.assertTrue(session._closed)


if __name__ == "__main__":
    unittest.main()
