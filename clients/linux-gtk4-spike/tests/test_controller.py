from __future__ import annotations

import contextlib
import io
import sys
import unittest

from wobbegong_linux_spike.__main__ import headless_self_test
from wobbegong_linux_spike.controller import SpikeController
from wobbegong_linux_spike.core_session import CoreSessionError
from wobbegong_linux_spike.fake_session import FakeCoreSession
from wobbegong_linux_spike.model import (
    ContributionResource,
    CoreSnapshot,
    RoomSelector,
    SearchTerm,
    TimelinePageView,
)


class _LeakyLockFake(FakeCoreSession):
    def lock_profile(self) -> CoreSnapshot:
        prior = self._snapshot()
        locked = super().lock_profile()
        return CoreSnapshot(
            profile=locked.profile,
            status=locked.status,
            community_title=prior.community_title,
            rooms=prior.rooms,
            timeline=prior.timeline,
            timeline_total=prior.timeline_total,
            contributions=prior.contributions,
        )


class _TerminalPageFake(FakeCoreSession):
    def timeline_page(self, start: int, count: int = 64) -> TimelinePageView:
        del start, count
        raise CoreSessionError("CoreTimeout", "The local core call timed out.")


class ControllerStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.session = FakeCoreSession()
        self.controller = SpikeController(self.session)

    def tearDown(self) -> None:
        self.controller.close()

    def test_explicit_profile_approval_unlock_and_lock_redaction(self) -> None:
        initial = self.controller.initialize()
        self.assertIsNotNone(initial.status)
        self.assertTrue(initial.status.local_only)
        self.assertFalse(initial.status.network_io_available)
        self.assertFalse(initial.status.platform_supported)

        created = self.controller.create_profile()
        self.assertTrue(created.profile.locked)
        self.assertEqual(created.rooms, ())
        self.assertEqual(created.timeline, ())

        approved = self.controller.approve_second_device()
        self.assertEqual(approved.profile.approval, "approved")

        unlocked = self.controller.unlock_profile()
        self.assertTrue(unlocked.unlocked)
        self.assertEqual(len(unlocked.rooms), 3)
        self.assertLessEqual(len(unlocked.timeline), 64)
        self.assertEqual(
            tuple(setting.resource for setting in unlocked.contributions),
            tuple(ContributionResource),
        )
        self.assertTrue(all(not setting.enabled for setting in unlocked.contributions))

        locked = self.controller.lock_profile()
        self.assertTrue(locked.profile.locked)
        self.assertEqual(locked.community_title, "")
        self.assertEqual(locked.rooms, ())
        self.assertEqual(locked.timeline, ())
        self.assertEqual(locked.timeline_total, 0)
        self.assertEqual(locked.contributions, ())
        self.assertEqual(
            self.session.calls,
            [
                "get_status",
                "create_profile",
                "approve_second_device",
                "unlock_profile",
                "lock_profile",
            ],
        )

    def test_controller_redacts_even_a_leaky_locked_fake_snapshot(self) -> None:
        controller = SpikeController(_LeakyLockFake())
        try:
            controller.initialize()
            controller.create_profile()
            controller.approve_second_device()
            controller.unlock_profile()
            self.assertTrue(controller.state.rooms)
            locked = controller.lock_profile()
            self.assertTrue(locked.profile.locked)
            self.assertEqual(locked.rooms, ())
            self.assertEqual(locked.timeline, ())
            self.assertEqual(locked.contributions, ())
        finally:
            controller.close()

    def test_v2_browsing_controller_pages_searches_marks_and_redacts_after_lock(self) -> None:
        self.controller.initialize()
        self.controller.create_profile()
        self.controller.approve_second_device()
        unlocked = self.controller.unlock_profile()
        self.assertEqual(unlocked.timeline, ())
        self.assertIsNone(unlocked.selected_room)

        selected = self.controller.select_room(RoomSelector.GENERAL)
        self.assertIsNotNone(selected.selected_room)
        self.assertIs(selected.selected_room.selector, RoomSelector.GENERAL)

        first = self.controller.load_timeline_page(0)
        self.assertEqual(first.timeline_start, 0)
        self.assertEqual(first.timeline_next_start, 64)
        self.assertTrue(first.timeline_has_more)
        self.assertEqual(len(first.timeline), 64)
        self.assertEqual((first.timeline[0].ordinal, first.timeline[-1].ordinal), (0, 63))

        second = self.controller.load_next_timeline_page()
        self.assertEqual(second.timeline_start, 64)
        self.assertEqual(second.timeline_next_start, 128)
        self.assertEqual(
            (second.timeline[0].ordinal, second.timeline[-1].ordinal), (64, 127)
        )

        searched = self.controller.search_room(SearchTerm.ATTACHMENT)
        self.assertIs(searched.search_term, SearchTerm.ATTACHMENT)
        self.assertEqual(len(searched.search_results), 20)
        self.assertTrue(
            all(item.kind == "attachment" for item in searched.search_results)
        )

        unread = self.controller.mark_selected_room_read()
        self.assertEqual(tuple(room.unread_count for room in unread.rooms), (0, 2, 0))
        self.assertEqual(unread.total_unread, 2)
        self.assertEqual(unread.selected_room.unread_count, 0)

        locked = self.controller.lock_profile()
        self.assertTrue(locked.profile.locked)
        self.assertIsNone(locked.selected_room)
        self.assertEqual(locked.timeline, ())
        self.assertEqual(locked.search_results, ())

        post_lock = self.controller.load_timeline_page(0)
        self.assertTrue(post_lock.profile.locked)
        self.assertEqual(post_lock.rooms, ())
        self.assertEqual(post_lock.timeline, ())
        self.assertEqual(post_lock.search_results, ())
        self.assertIn("ProfileLocked", post_lock.notice)
        self.assertEqual(
            self.session.calls[-6:],
            [
                "select_room",
                "timeline_page",
                "timeline_page",
                "search_room",
                "mark_room_read",
                "lock_profile",
            ],
        )

        reunlocked = self.controller.unlock_profile()
        self.assertTrue(reunlocked.unlocked)
        self.assertIsNone(reunlocked.selected_room)
        self.assertEqual(reunlocked.timeline, ())
        with self.assertRaises(CoreSessionError) as raised:
            self.controller.load_timeline_page(0)
        self.assertEqual(raised.exception.code, "RoomSelectionRequired")
        self.assertTrue(self.controller.state.unlocked)
        self.assertTrue(self.controller.state.rooms)

        freshly_selected = self.controller.select_room(RoomSelector.ACCESSIBILITY)
        self.assertIs(
            freshly_selected.selected_room.selector, RoomSelector.ACCESSIBILITY
        )
        fresh_page = self.controller.load_timeline_page(0)
        self.assertEqual(
            (fresh_page.timeline[0].ordinal, len(fresh_page.timeline)),
            (0, 64),
        )

    def test_lock_attempt_redacts_before_failure_and_never_restores_content(self) -> None:
        self.controller.initialize()
        self.controller.create_profile()
        self.controller.approve_second_device()
        self.controller.unlock_profile()
        self.controller.select_room(RoomSelector.GENERAL)
        self.controller.load_timeline_page(0)
        self.controller.search_room(SearchTerm.STATUS)
        self.assertTrue(self.controller.state.rooms)
        self.assertTrue(self.controller.state.timeline)
        self.assertTrue(self.controller.state.search_results)

        redacted = self.controller.redact_for_lock_attempt()
        self.assertTrue(redacted.profile.locked)
        self.assertEqual(redacted.rooms, ())
        self.assertEqual(redacted.timeline, ())
        self.assertIsNone(redacted.selected_room)
        self.assertEqual(redacted.search_results, ())
        self.assertEqual(redacted.contributions, ())
        failed = self.controller.record_safe_error("CoreTimeout")
        self.assertTrue(failed.profile.locked)
        self.assertEqual(failed.rooms, ())
        self.assertEqual(failed.timeline, ())
        self.assertIsNone(failed.selected_room)
        self.assertEqual(failed.search_results, ())
        self.assertEqual(failed.contributions, ())

    def test_terminal_session_failure_redacts_but_modeled_nonterminal_error_does_not(self) -> None:
        nonterminal = SpikeController(FakeCoreSession())
        try:
            nonterminal.initialize()
            nonterminal.create_profile()
            nonterminal.approve_second_device()
            before = nonterminal.unlock_profile()
            self.assertTrue(before.rooms)
            after = nonterminal.record_safe_error("RoomSelectionRequired")
            self.assertTrue(after.unlocked)
            self.assertEqual(after.rooms, before.rooms)
            self.assertEqual(after.contributions, before.contributions)
        finally:
            nonterminal.close()

        terminal = SpikeController(_TerminalPageFake())
        try:
            terminal.initialize()
            terminal.create_profile()
            terminal.approve_second_device()
            terminal.unlock_profile()
            terminal.select_room(RoomSelector.GENERAL)
            self.assertTrue(terminal.state.rooms)
            with self.assertRaises(CoreSessionError) as raised:
                terminal.load_timeline_page(0)
            self.assertEqual(raised.exception.code, "CoreTimeout")
            self.assertTrue(terminal.state.profile.locked)
            self.assertEqual(terminal.state.rooms, ())
            self.assertIsNone(terminal.state.selected_room)
            self.assertEqual(terminal.state.timeline, ())
            self.assertEqual(terminal.state.search_results, ())
            self.assertEqual(terminal.state.contributions, ())
        finally:
            terminal.close()

        worker_catch = SpikeController(FakeCoreSession())
        try:
            worker_catch.initialize()
            worker_catch.create_profile()
            worker_catch.approve_second_device()
            worker_catch.unlock_profile()
            worker_catch.select_room(RoomSelector.GENERAL)
            worker_catch.load_timeline_page(0)
            redacted = worker_catch.record_safe_error("ProtocolViolation")
            self.assertTrue(redacted.profile.locked)
            self.assertEqual(redacted.rooms, ())
            self.assertEqual(redacted.timeline, ())
            self.assertEqual(redacted.contributions, ())
        finally:
            worker_catch.close()

    def test_verify_disabled_control_calls_host_and_reports_moratorium(self) -> None:
        self.controller.initialize()
        self.controller.create_profile()
        self.controller.approve_second_device()
        self.controller.unlock_profile()
        for resource in ContributionResource:
            state = self.controller.verify_contribution_disabled(resource)
            self.assertIn("MoratoriumActive", state.notice)
        self.assertEqual(self.session.verified_resources, list(ContributionResource))
        self.assertEqual(
            self.session.calls.count("verify_contribution_disabled"),
            len(ContributionResource),
        )

    def test_headless_self_test_does_not_import_gtk(self) -> None:
        self.assertNotIn("gi", sys.modules)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(headless_self_test(), 0)
        self.assertNotIn("gi", sys.modules)
        self.assertIn('"passed": true', output.getvalue())


if __name__ == "__main__":
    unittest.main()
