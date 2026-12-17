"""Explicit opt-in real browser tests; unit tests never launch a browser."""

import os
import unittest
from unittest.mock import Mock

from testing.gui_api.protocol import GuiApiError, validate_snapshot
from testing.gui_api.web import ASSETS, ROOM_PROMPT, WebAdapter, _label


class WebBoundaryTests(unittest.TestCase):
    def test_only_fixed_local_assets_are_allowed(self):
        class Route:
            def __init__(self, url):
                self.request = type("Request", (), {"url": url})()
                self.outcome = None
            def continue_(self): self.outcome = "allow"
            def abort(self): self.outcome = "deny"
        for url in ("https://example.invalid/", "http://127.0.0.1:8080/api/snapshot",
                    "file:///etc/passwd", next(iter(ASSETS)) + "?token=canary"):
            route = Route(url)
            WebAdapter._route(route)
            self.assertEqual(route.outcome, "deny")
        for url in ASSETS:
            route = Route(url)
            WebAdapter._route(route)
            self.assertEqual(route.outcome, "allow")

    def test_label_projection_is_byte_bounded(self):
        self.assertLessEqual(len(_label("🐟" * 100).encode()), 96)

    def test_unarmed_unexpected_repeated_and_late_prompts_are_cancelled(self):
        adapter = WebAdapter.__new__(WebAdapter)
        adapter._prompt_answer = None

        def dialog(kind="prompt", message=ROOM_PROMPT):
            return Mock(type=kind, message=message)

        unarmed = dialog()
        adapter._on_dialog(unarmed)
        unarmed.dismiss.assert_called_once_with()
        unarmed.accept.assert_not_called()
        for dialogs in ([dialog("confirm"), dialog()],
                        [dialog(message="unrelated synthetic prompt"), dialog()],
                        [dialog(), dialog()]):
            handle = Mock()
            handle.evaluate.return_value = True
            handle.click.side_effect = lambda **_kwargs: [adapter._on_dialog(d) for d in dialogs]
            with self.assertRaises(GuiApiError) as error:
                adapter._click_prompt(handle, "synthetic-room")
            self.assertEqual(error.exception.code, "DriverFailure")
            self.assertIsNone(adapter._prompt_answer)
            # A second dialog can never consume the one-shot answer.
            dialogs[1].accept.assert_not_called()
            dialogs[1].dismiss.assert_called_once_with()
        late = dialog()
        adapter._on_dialog(late)
        late.accept.assert_not_called()
        late.dismiss.assert_called_once_with()

    def test_prompt_answer_is_one_shot_and_cleared_on_every_exit(self):
        adapter = WebAdapter.__new__(WebAdapter)
        adapter._prompt_answer = None
        prompt = Mock(type="prompt", message=ROOM_PROMPT)
        handle = Mock()
        handle.evaluate.return_value = True
        handle.click.side_effect = lambda **_kwargs: adapter._on_dialog(prompt)
        adapter._click_prompt(handle, "synthetic-room")
        prompt.accept.assert_called_once_with("synthetic-room")
        self.assertIsNone(adapter._prompt_answer)
        for effect in (None, RuntimeError("synthetic failure")):
            handle.click.side_effect = effect
            with self.assertRaises((GuiApiError, RuntimeError)):
                adapter._click_prompt(handle, "never-retained")
            self.assertIsNone(adapter._prompt_answer)

    def test_prompt_rejects_other_targets_and_unbounded_values_before_click(self):
        adapter = WebAdapter.__new__(WebAdapter)
        adapter._prompt_answer = None
        handle = Mock()
        handle.evaluate.return_value = False
        for value in ("synthetic-room", "🐟" * 129, "\0", None):
            with self.subTest(value=value), self.assertRaises(GuiApiError) as error:
                adapter._click_prompt(handle, value)
            self.assertEqual(error.exception.code, "Unsupported")
        handle.click.assert_not_called()
        self.assertIsNone(adapter._prompt_answer)

    def test_fixed_actions_refuse_modal_and_outside_owned_page(self):
        adapter = WebAdapter.__new__(WebAdapter)
        adapter._page = Mock()
        adapter._page.locator.return_value.count.return_value = 1
        for action in ("command_palette", "history_start", "history_end"):
            with self.subTest(action=action), self.assertRaises(GuiApiError) as error:
                adapter._action(action)
            self.assertEqual(error.exception.code, "Disabled")
        adapter._page.keyboard.press.assert_not_called()
        adapter._page.locator.return_value.evaluate.assert_not_called()
        adapter._page.locator.return_value.count.return_value = 0
        adapter._page.locator.return_value.evaluate.return_value = False
        for action in ("command_palette", "history_start", "history_end"):
            with self.subTest(inert_action=action), self.assertRaises(GuiApiError) as error:
                adapter._action(action)
            self.assertEqual(error.exception.code, "Disabled")
        adapter._page.keyboard.press.assert_not_called()
        adapter._closed = False
        adapter._page.url = "https://example.invalid/"
        for action in ("command_palette", "command_palette_cancel"):
            with self.subTest(outside_page=action), self.assertRaises(GuiApiError) as error:
                adapter.handle({"op": "action", "value": action})
            self.assertEqual(error.exception.code, "Unavailable")

    def test_arbitrary_actions_and_viewport_inputs_are_refused_before_launch(self):
        adapter = WebAdapter.__new__(WebAdapter)
        for value in (None, {}, "Control+k", "document.body", "history_start;anything"):
            with self.assertRaises(GuiApiError) as error:
                adapter._action(value)
            self.assertEqual(error.exception.code, "Unsupported")
        for viewport in (None, {}, "100000x100000", "../gtk"):
            with self.assertRaises(GuiApiError) as error:
                WebAdapter(viewport=viewport)
            self.assertEqual(error.exception.code, "Unsupported")

    def test_palette_cancel_refuses_missing_wrong_multiple_inert_or_inactive_targets(self):
        cases = (
            ("no modal", 0, True, True, True),
            ("wrong modal", 1, False, True, True),
            ("multiple modals", 2, True, True, True),
            ("inert palette", 1, False, True, True),
            ("hidden input", 1, True, False, True),
            ("disabled input", 1, True, True, False),
        )
        for label, count, allowed, visible, enabled in cases:
            with self.subTest(case=label):
                adapter = WebAdapter.__new__(WebAdapter)
                adapter._page = Mock()
                dialogs = Mock()
                dialogs.count.return_value = count
                dialogs.evaluate.return_value = allowed
                command_input = Mock()
                command_input.is_visible.return_value = visible
                command_input.is_enabled.return_value = enabled
                targets = {"dialog[open]": dialogs,
                           "#commandDialog[open] #commandInput": command_input}
                adapter._page.locator.side_effect = targets.__getitem__
                with self.assertRaises(GuiApiError) as error:
                    adapter._action("command_palette_cancel")
                self.assertEqual(error.exception.code, "Disabled")
                command_input.press.assert_not_called()
                adapter._page.keyboard.press.assert_not_called()
                if count == 1:
                    dialogs.evaluate.assert_called_once_with(
                        "e => e.id === 'commandDialog' && !e.closest('[inert]')")
                else:
                    dialogs.evaluate.assert_not_called()

    def test_palette_cancel_presses_only_fixed_escape_on_owned_active_input(self):
        adapter = WebAdapter.__new__(WebAdapter)
        adapter._page = Mock()
        dialogs = Mock()
        dialogs.count.return_value = 1
        dialogs.evaluate.return_value = True
        command_input = Mock()
        command_input.is_visible.return_value = True
        command_input.is_enabled.return_value = True
        targets = {"dialog[open]": dialogs,
                   "#commandDialog[open] #commandInput": command_input}
        adapter._page.locator.side_effect = targets.__getitem__
        adapter._action("command_palette_cancel")
        dialogs.evaluate.assert_called_once_with(
            "e => e.id === 'commandDialog' && !e.closest('[inert]')")
        command_input.is_visible.assert_called_once_with()
        command_input.is_enabled.assert_called_once_with()
        command_input.press.assert_called_once_with("Escape", timeout=3000)
        command_input.evaluate.assert_not_called()
        adapter._page.keyboard.press.assert_not_called()
        adapter._page.evaluate.assert_not_called()

    def test_overlay_click_requires_an_uncovered_point_and_never_forces_input(self):
        handle = Mock()
        handle.evaluate.side_effect = [True, None]
        with self.assertRaises(GuiApiError) as error:
            WebAdapter._click_control(handle)
        self.assertEqual(error.exception.code, "Disabled")
        handle.click.assert_not_called()
        handle.evaluate.side_effect = [True, {"x": 2, "y": 2}]
        WebAdapter._click_control(handle)
        handle.click.assert_called_once_with(position={"x": 2, "y": 2}, timeout=3000)


@unittest.skipUnless(os.environ.get("WOBBEGONG_RUN_GUI_WEB_TEST") == "1", "explicit disposable-browser opt-in required")
class WebGuiTests(unittest.TestCase):
    def setUp(self):
        self.adapter = WebAdapter()
        self.addCleanup(self.adapter.close)
        self.view = validate_snapshot(self.adapter.handle({"op": "inspect"}))

    def control(self, label=None, kind=None):
        matches = [x for x in self.view["controls"]
                   if (label is None or label.casefold() in x["label"].casefold())
                   and (kind is None or x["kind"] == kind) and x["enabled"]]
        self.assertEqual(len(matches), 1, (label, kind, [x["label"] for x in matches]))
        return matches[0]["id"]

    def send(self, op, target=None, value=None):
        request = {"op": op}
        if target is not None:
            request["target"] = target
        if value is not None:
            request["value"] = value
        self.view = validate_snapshot(self.adapter.handle(request))

    def test_real_composer_changes_fixture_only_and_rejects_stale_handles(self):
        count = self.view["view"]["timeline_count"]
        target = self.control(kind="text")
        self.send("set_text", target, "synthetic GUI API check")
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "set_text", "target": target, "value": "must not apply"})
        self.assertEqual(error.exception.code, "StaleTarget")
        self.send("click", self.control("send message"))
        self.assertEqual(self.view["view"]["timeline_count"], count + 1)
        self.assertIsNone(self.view["view"]["locked"])

    def test_search_modal_hides_background_controls_and_can_close(self):
        self.send("click", self.control("search"))
        self.assertTrue(all(x["label"] != "messageInput" for x in self.view["controls"]))
        self.send("set_text", self.control(kind="text"), "Wobbegong")
        self.send("click", self.control("close"))
        self.assertTrue(any(x["kind"] == "text" for x in self.view["controls"]))

    def test_room_prompt_creation_cancellation_and_stale_target(self):
        count = self.view["view"]["room_count"]
        def create_target():
            return next(x["id"] for x in self.view["controls"]
                        if x["label"].startswith("Create a room in ") and x["enabled"])
        # Ordinary click remains cancellation; explicit prompt input is required.
        self.send("click", create_target())
        self.assertEqual(self.view["view"]["room_count"], count)
        old = create_target()
        self.send("click_prompt", old, "synthetic-api-room")
        self.assertEqual(self.view["view"]["room_count"], count + 1)
        self.assertIsNone(self.adapter._prompt_answer)
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "click_prompt", "target": old, "value": "must-not-create"})
        self.assertEqual(error.exception.code, "StaleTarget")
        self.send("click_prompt", create_target(), "")
        self.assertEqual(self.view["view"]["room_count"], count + 1)
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "click_prompt", "target": self.control("search"), "value": "wrong-target"})
        self.assertEqual(error.exception.code, "Unsupported")

    def test_command_palette_drives_normal_handler_and_modal_refusal(self):
        old = self.control(kind="text")
        self.send("action", value="command_palette")
        self.assertTrue(all(x["label"] != "messageInput" for x in self.view["controls"]))
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "set_text", "target": old, "value": "must-not-apply"})
        self.assertEqual(error.exception.code, "StaleTarget")
        for action in ("command_palette", "history_start", "history_end"):
            with self.assertRaises(GuiApiError) as error:
                self.adapter.handle({"op": "action", "value": action})
            self.assertEqual(error.exception.code, "Disabled")
        self.send("set_text", self.control(kind="text"), "settings")
        self.send("click", self.control("settings", kind="button"))
        self.assertTrue(all(x["label"] != "messageInput" for x in self.view["controls"]))
        self.send("click", self.control("close"))
        self.assertTrue(any(x["label"] == "messageInput" for x in self.view["controls"]))

    def test_fixed_history_actions_reveal_jump_button(self):
        # The small initial demo fits on desktop; grow it only through the real
        # synthetic composer so this is a scroll test, not a DOM/state patch.
        for _ in range(2):
            self.send("set_text", self.control(kind="text"), "synthetic history line\n" * 20)
            self.send("click", self.control("send message"))
        count = self.view["view"]["timeline_count"]
        self.send("action", value="history_start")
        self.send("click", self.control("jump to latest"))
        self.assertFalse(any("jump to latest" in x["label"].casefold() for x in self.view["controls"]))
        self.send("action", value="history_start")
        self.send("action", value="history_end")
        self.assertEqual(self.view["view"]["timeline_count"], count)
        self.assertFalse(any("jump to latest" in x["label"].casefold() for x in self.view["controls"]))

    def test_unmatched_palette_can_cancel_without_changing_draft_room_or_timeline(self):
        draft = "synthetic unsent palette-cancellation draft"
        self.send("set_text", self.control(kind="text"), draft)
        before = self.view["view"].copy()
        # Read only fixed disposable-fixture DOM projections; all mutations use
        # the API, which intentionally does not expose input values or history.
        room = self.adapter._page.locator("#roomTitle").inner_text()
        messages = self.adapter._page.locator("#messageList [data-message-id]")
        message_ids = messages.evaluate_all("es => es.map(e => e.getAttribute('data-message-id'))")
        self.send("action", value="command_palette")
        self.send("set_text", self.control(kind="text"), "unmatched-synthetic-command-849261")
        self.assertFalse(any(x["kind"] == "button" for x in self.view["controls"]))
        old_palette_target = self.control(kind="text")
        generation = self.view["generation"]
        self.send("action", value="command_palette_cancel")
        self.assertGreater(self.view["generation"], generation)
        self.assertTrue(any(x["label"] == "messageInput" for x in self.view["controls"]))
        self.assertEqual(self.adapter._page.locator("#messageInput").input_value(), draft)
        self.assertEqual(self.view["view"], before)
        self.assertEqual(self.adapter._page.locator("#roomTitle").inner_text(), room)
        self.assertEqual(messages.evaluate_all("es => es.map(e => e.getAttribute('data-message-id'))"),
                         message_ids)
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "set_text", "target": old_palette_target, "value": "must-not-apply"})
        self.assertEqual(error.exception.code, "StaleTarget")
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "action", "value": "command_palette_cancel"})
        self.assertEqual(error.exception.code, "Disabled")
        self.send("click", self.control("search"))
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "action", "value": "command_palette_cancel"})
        self.assertEqual(error.exception.code, "Disabled")
        self.assertTrue(self.adapter._page.locator("#searchDialog").is_visible())
        self.send("click", self.control("close"))
        self.assertEqual(self.adapter._page.locator("#messageInput").input_value(), draft)

    def test_mobile_viewport_exposes_responsive_controls(self):
        self.adapter.close()
        self.adapter = WebAdapter(viewport="mobile")
        self.addCleanup(self.adapter.close)
        self.view = validate_snapshot(self.adapter.handle({"op": "inspect"}))
        self.send("click", self.control("open room list"))
        self.assertFalse(any(x["label"] == "messageInput" for x in self.view["controls"]))
        for action in ("history_start", "history_end", "command_palette"):
            with self.assertRaises(GuiApiError) as error:
                self.adapter.handle({"op": "action", "value": action})
            self.assertEqual(error.exception.code, "Disabled")
        target = next(x["id"] for x in self.view["controls"]
                      if x["label"].startswith("Create a room in ") and x["enabled"])
        count = self.view["view"]["room_count"]
        self.send("click_prompt", target, "synthetic-mobile-room")
        self.assertEqual(self.view["view"]["room_count"], count + 1)
        self.send("click", self.control("close navigation overlay"))
        self.assertTrue(any(x["label"] == "messageInput" for x in self.view["controls"]))
        self.send("click", self.control("show member list"))
        self.assertFalse(any(x["label"] == "messageInput" for x in self.view["controls"]))
        self.send("click", self.control("close navigation overlay"))
        self.assertTrue(any(x["label"] == "messageInput" for x in self.view["controls"]))


if __name__ == "__main__":
    unittest.main()
