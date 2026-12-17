"""Opt-in browser geometry regression for the responsive composer."""

import os
import unittest
from contextlib import closing

from testing.gui_api.protocol import validate_snapshot
from testing.gui_api.web import WebAdapter


@unittest.skipUnless(
    os.environ.get("WOBBEGONG_RUN_GUI_WEB_TEST") == "1",
    "explicit disposable-browser opt-in required",
)
class WebComposerLayoutTests(unittest.TestCase):
    def test_composer_and_send_remain_inside_conversation(self):
        for viewport in ("desktop", "mobile"):
            with self.subTest(viewport=viewport), closing(
                WebAdapter(viewport=viewport)
            ) as adapter:
                view = validate_snapshot(adapter.handle({"op": "inspect"}))

                def assert_geometry():
                    conversation = adapter._page.locator("#conversation")
                    send = adapter._page.locator("#sendButton")
                    conversation_box = conversation.bounding_box()
                    self.assertIsNotNone(conversation_box)
                    tolerance = 1
                    for selector in ("#composerForm", "#sendButton"):
                        box = adapter._page.locator(selector).bounding_box()
                        self.assertIsNotNone(box)
                        for edge in ("x", "y"):
                            self.assertGreaterEqual(
                                box[edge], conversation_box[edge] - tolerance, selector
                            )
                        self.assertLessEqual(
                            box["x"] + box["width"],
                            conversation_box["x"] + conversation_box["width"] + tolerance,
                            selector,
                        )
                        self.assertLessEqual(
                            box["y"] + box["height"],
                            conversation_box["y"] + conversation_box["height"] + tolerance,
                            selector,
                        )
                    self.assertTrue(
                        send.evaluate(
                            """e => {
                                const r = e.getBoundingClientRect();
                                const hit = document.elementFromPoint(
                                    r.left + r.width / 2, r.top + r.height / 2);
                                return hit === e || e.contains(hit);
                            }"""
                        )
                    )

                assert_geometry()
                for draft in ("short synthetic draft", "line one\nline two\nline three"):
                    target = next(
                        item["id"]
                        for item in view["controls"]
                        if item["kind"] == "text" and item["enabled"]
                    )
                    view = validate_snapshot(
                        adapter.handle({"op": "set_text", "target": target, "value": draft})
                    )
                    assert_geometry()

                before = view["view"]["timeline_count"]
                send_target = next(
                    item["id"]
                    for item in view["controls"]
                    if item["kind"] == "button"
                    and "send message" in item["label"].casefold()
                    and item["enabled"]
                )
                view = validate_snapshot(
                    adapter.handle({"op": "click", "target": send_target})
                )
                self.assertEqual(view["view"]["timeline_count"], before + 1)


if __name__ == "__main__":
    unittest.main()
