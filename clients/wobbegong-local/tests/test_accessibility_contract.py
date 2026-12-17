"""Static accessibility and privacy contract for the local web client.

The checks intentionally use only the Python standard library.  They inspect
the shipped HTML/CSS rather than relying on a browser-specific accessibility
tree, so passing them is a prerequisite for (not a replacement for) keyboard,
screen-reader, zoom, and responsive-layout testing in a real browser.

Run from the repository root with::

    python3 clients/wobbegong-local/tests/test_accessibility_contract.py
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
import re
import unittest
from urllib.parse import urlsplit


CLIENT_ROOT = Path(__file__).resolve().parents[1]
WEB_ROOT = CLIENT_ROOT / "web"
INDEX_PATH = WEB_ROOT / "index.html"

VOID_ELEMENTS = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}
NATIVE_INTERACTIVE = {"button", "input", "select", "textarea"}
INTERACTIVE_ROLES = {
    "button",
    "checkbox",
    "link",
    "menuitem",
    "option",
    "radio",
    "switch",
    "tab",
}
URL_ATTRIBUTES = {"action", "formaction", "href", "poster", "src"}
NETWORK_SCHEMES = {"ftp", "http", "https", "ws", "wss"}
ID_REFERENCE_ATTRIBUTES = {
    "aria-controls",
    "aria-describedby",
    "aria-details",
    "aria-errormessage",
    "aria-labelledby",
}
NON_FETCH_NAMESPACE_LITERALS = {
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/1999/xlink",
    "http://www.w3.org/2000/svg",
}


@dataclass
class Element:
    """The small amount of DOM-like state needed by the contract."""

    tag: str
    attrs: dict[str, str]
    line: int
    parent: int | None
    text_parts: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return " ".join(" ".join(self.text_parts).split())

    def location(self) -> str:
        return f"<{self.tag}> on line {self.line}"


class DocumentParser(HTMLParser):
    """Collect elements, descendant text, and user-visible document text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[Element] = []
        self.stack: list[int] = []
        self.visible_text_parts: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        normalized_tag = tag.casefold()
        normalized_attrs = {
            name.casefold(): "" if value is None else value
            for name, value in attrs
        }
        parent = self.stack[-1] if self.stack else None
        self.elements.append(
            Element(normalized_tag, normalized_attrs, self.getpos()[0], parent)
        )
        if normalized_tag not in VOID_ELEMENTS:
            self.stack.append(len(self.elements) - 1)

    def handle_startendtag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        self.handle_starttag(tag, attrs)
        if self.stack and self.elements[self.stack[-1]].tag == tag.casefold():
            self.stack.pop()

    def handle_endtag(self, tag: str) -> None:
        normalized_tag = tag.casefold()
        for position in range(len(self.stack) - 1, -1, -1):
            if self.elements[self.stack[position]].tag == normalized_tag:
                del self.stack[position:]
                return

    def handle_data(self, data: str) -> None:
        if not data.strip():
            return
        for index in self.stack:
            self.elements[index].text_parts.append(data)
        hidden_container = any(
            self.elements[index].tag in {"script", "style", "template"}
            for index in self.stack
        )
        if not hidden_container:
            self.visible_text_parts.append(data)

    @property
    def visible_text(self) -> str:
        return " ".join(" ".join(self.visible_text_parts).split())


def is_external_url(value: str) -> bool:
    """Return whether an HTML/CSS URL can contact a network origin."""

    candidate = value.strip().strip("\"'")
    if candidate.startswith("//"):
        return True
    return urlsplit(candidate).scheme.casefold() in NETWORK_SCHEMES


def srcset_urls(value: str) -> list[str]:
    return [
        candidate.strip().split()[0]
        for candidate in value.split(",")
        if candidate.strip()
    ]


class AccessibilityContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not INDEX_PATH.is_file():
            raise AssertionError(f"missing local client entry point: {INDEX_PATH}")
        cls.html = INDEX_PATH.read_text(encoding="utf-8")
        cls.parser = DocumentParser()
        cls.parser.feed(cls.html)
        cls.parser.close()

        cls.ids: dict[str, Element] = {}
        duplicate_ids: list[str] = []
        for element in cls.parser.elements:
            element_id = element.attrs.get("id", "").strip()
            if not element_id:
                continue
            if element_id in cls.ids:
                duplicate_ids.append(element_id)
            cls.ids[element_id] = element
        cls.duplicate_ids = duplicate_ids

        css_parts = [
            element.text for element in cls.parser.elements if element.tag == "style"
        ]
        css_files = sorted(WEB_ROOT.rglob("*.css"))
        css_parts.extend(path.read_text(encoding="utf-8") for path in css_files)
        cls.css = "\n".join(css_parts)
        cls.javascript = "\n".join(
            path.read_text(encoding="utf-8")
            for path in sorted(WEB_ROOT.rglob("*.js"))
        )

    def _has_accessible_name(self, element: Element) -> bool:
        if element.attrs.get("aria-label", "").strip():
            return True
        if self._has_valid_labelled_by(element):
            return True
        if element.attrs.get("title", "").strip() or element.text:
            return True
        if element.tag == "input":
            input_type = element.attrs.get("type", "text").casefold()
            if input_type in {"button", "reset", "submit"}:
                return bool(element.attrs.get("value", "").strip())
        return False

    def _has_valid_labelled_by(self, element: Element) -> bool:
        labelled_by = element.attrs.get("aria-labelledby", "").split()
        return bool(labelled_by) and all(
            reference in self.ids
            and (
                self.ids[reference].text
                or self.ids[reference].attrs.get("aria-label", "").strip()
            )
            for reference in labelled_by
        )

    def _has_form_label(self, element: Element) -> bool:
        if self._has_accessible_name(element):
            return True
        element_id = element.attrs.get("id", "").strip()
        if element_id and any(
            candidate.tag == "label"
            and candidate.attrs.get("for", "").strip() == element_id
            and candidate.text
            for candidate in self.parser.elements
        ):
            return True
        parent = element.parent
        while parent is not None:
            ancestor = self.parser.elements[parent]
            if ancestor.tag == "label" and ancestor.text:
                return True
            parent = ancestor.parent
        return False

    def test_document_has_keyboard_navigable_landmarks(self) -> None:
        html_elements = [
            element for element in self.parser.elements if element.tag == "html"
        ]
        self.assertEqual(len(html_elements), 1, "index.html must contain one <html> root")
        self.assertTrue(
            html_elements[0].attrs.get("lang", "").strip(),
            "the document language must be declared",
        )
        self.assertFalse(self.duplicate_ids, f"duplicate element IDs: {self.duplicate_ids}")

        titles = [element for element in self.parser.elements if element.tag == "title"]
        self.assertEqual(len(titles), 1, "the local client needs one document title")
        self.assertTrue(titles[0].text, "the document title must not be empty")

        mains = [element for element in self.parser.elements if element.tag == "main"]
        self.assertEqual(len(mains), 1, "use exactly one semantic <main> landmark")
        main_id = mains[0].attrs.get("id", "").strip()
        self.assertTrue(main_id, "the main landmark needs an ID for the skip link")
        skip_links = [
            element
            for element in self.parser.elements
            if element.tag == "a"
            and element.attrs.get("href", "") == f"#{main_id}"
            and element.text
        ]
        self.assertTrue(skip_links, "provide a visible-on-focus skip link to <main>")

        navs = [element for element in self.parser.elements if element.tag == "nav"]
        self.assertTrue(navs, "room/community navigation must use a <nav> landmark")
        for nav in navs:
            self.assertTrue(
                nav.attrs.get("aria-label", "").strip()
                or nav.attrs.get("aria-labelledby", "").strip(),
                f"{nav.location()} needs a distinct accessible label",
            )

        headings = [element for element in self.parser.elements if element.tag == "h1"]
        self.assertEqual(len(headings), 1, "the view needs one nonempty <h1>")
        self.assertTrue(headings[0].text, "the <h1> must not be empty")

        for element in self.parser.elements:
            tabindex = element.attrs.get("tabindex", "").strip()
            if tabindex:
                self.assertFalse(
                    tabindex.lstrip("+").isdecimal() and int(tabindex) > 0,
                    f"positive tabindex creates an unsafe focus order at {element.location()}",
                )
            role = element.attrs.get("role", "").casefold()
            if role in INTERACTIVE_ROLES and element.tag not in NATIVE_INTERACTIVE:
                native_link = element.tag == "a" and bool(element.attrs.get("href"))
                self.assertTrue(
                    native_link or tabindex == "0",
                    f"custom {role!r} at {element.location()} must be keyboard focusable",
                )

    def test_every_control_and_meaningful_image_is_labeled(self) -> None:
        for element in self.parser.elements:
            if (
                element.tag == "input"
                and element.attrs.get("type", "").casefold() == "hidden"
            ):
                continue
            if element.tag in {"input", "select", "textarea"}:
                self.assertTrue(
                    self._has_form_label(element),
                    f"unlabeled form control at {element.location()}",
                )
            if (
                element.tag == "button"
                or element.attrs.get("role", "").casefold() in INTERACTIVE_ROLES
            ):
                self.assertTrue(
                    self._has_accessible_name(element),
                    f"unlabeled interactive control at {element.location()}",
                )
            if element.tag == "a" and element.attrs.get("href"):
                self.assertTrue(
                    self._has_accessible_name(element),
                    f"link without an accessible name at {element.location()}",
                )
            if element.tag == "img":
                self.assertIn(
                    "alt",
                    element.attrs,
                    f"image needs alt text (empty is allowed when decorative) at {element.location()}",
                )

        for element in self.parser.elements:
            if "onclick" not in element.attrs:
                continue
            native = element.tag in NATIVE_INTERACTIVE or (
                element.tag == "a" and bool(element.attrs.get("href"))
            )
            role = element.attrs.get("role", "").casefold()
            self.assertTrue(
                native
                or (
                    role in INTERACTIVE_ROLES
                    and element.attrs.get("tabindex") == "0"
                ),
                f"pointer-only click target at {element.location()}",
            )

        for element in self.parser.elements:
            for attribute in ID_REFERENCE_ATTRIBUTES:
                references = element.attrs.get(attribute, "").split()
                missing = [reference for reference in references if reference not in self.ids]
                self.assertFalse(
                    missing,
                    f"{attribute} at {element.location()} references missing IDs: {missing}",
                )

        for dialog in (
            element for element in self.parser.elements if element.tag == "dialog"
        ):
            self.assertTrue(
                dialog.attrs.get("aria-label", "").strip()
                or self._has_valid_labelled_by(dialog),
                f"dialog has no accessible name at {dialog.location()}",
            )

    def test_dynamic_updates_have_a_live_region(self) -> None:
        live_regions = [
            element
            for element in self.parser.elements
            if element.attrs.get("aria-live", "").casefold() in {"polite", "assertive"}
            or element.attrs.get("role", "").casefold() in {"alert", "log", "status"}
        ]
        self.assertTrue(
            live_regions,
            "message/send/connection updates need an aria-live region or status/log role",
        )
        for region in live_regions:
            self.assertNotEqual(
                region.attrs.get("aria-live", "").casefold(),
                "off",
                f"live region disabled at {region.location()}",
            )

    def test_confidentiality_and_route_state_are_written_as_text(self) -> None:
        visible = self.parser.visible_text.casefold()
        self.assertRegex(
            visible,
            r"\b(confidentiality|e2ee|encrypt(?:ed|ion)?|not encrypted|unencrypted)\b",
            "the UI must state its actual confidentiality/encryption status in text",
        )
        self.assertRegex(
            visible,
            r"\b(route|connection|transport)\b",
            "the UI must name the active route/connection/transport in text",
        )
        self.assertRegex(
            visible,
            r"\b(local|direct|relay|offline|online|unavailable|disconnected)\b",
            "the route text must include a concrete state, not an unlabeled icon",
        )

    def test_css_preserves_focus_reduces_motion_and_adapts_to_mobile(self) -> None:
        self.assertTrue(self.css.strip(), "the client needs inspectable CSS")
        self.assertRegex(
            self.css.casefold(),
            r":focus-visible\b",
            "keyboard focus needs an explicit :focus-visible treatment",
        )

        reduced_motion = re.search(
            r"@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)",
            self.css,
            flags=re.IGNORECASE,
        )
        self.assertIsNotNone(
            reduced_motion,
            "provide a prefers-reduced-motion: reduce media query",
        )
        reduced_tail = self.css[reduced_motion.start() : reduced_motion.start() + 2000]
        self.assertRegex(
            reduced_tail.casefold(),
            r"(?:animation(?:-duration)?|transition(?:-duration)?|scroll-behavior)\s*:\s*(?:none|0(?:\.0+)?(?:ms|s)?|0\.01ms|auto)",
            "the reduced-motion query must actually suppress motion",
        )

        viewports = [
            element.attrs.get("content", "").casefold()
            for element in self.parser.elements
            if element.tag == "meta"
            and element.attrs.get("name", "").casefold() == "viewport"
        ]
        self.assertTrue(
            any("width=device-width" in content for content in viewports),
            "mobile layout needs a width=device-width viewport",
        )
        self.assertRegex(
            self.css.casefold(),
            r"@media[^\{]*(?:max-width|min-width|width\s*[<>=])",
            "include a responsive width media query for narrow/mobile layouts",
        )

    def test_manual_reduce_motion_setting_has_a_real_css_effect(self) -> None:
        if "reduce-motion" not in self.javascript:
            self.skipTest("the client exposes no separate manual motion override")
        manual_rule = re.search(
            r"\.reduce-motion[^\{]*\{",
            self.css,
            flags=re.IGNORECASE,
        )
        self.assertIsNotNone(
            manual_rule,
            "the Reduce motion control toggles .reduce-motion, but CSS has no matching rule",
        )
        manual_tail = self.css[manual_rule.start() : manual_rule.start() + 2000]
        self.assertRegex(
            manual_tail.casefold(),
            r"(?:animation(?:-duration)?|transition(?:-duration)?|scroll-behavior)\s*:\s*(?:none|0(?:\.0+)?(?:ms|s)?|0\.01ms|auto)",
            "the manual .reduce-motion rule must actually suppress motion",
        )

    def test_custom_switches_keep_a_visible_keyboard_focus_ring(self) -> None:
        hidden_switch_input = re.search(
            r"\.switch\s+input\s*\{[^\}]*opacity\s*:\s*0(?:\.0+)?\s*;?[^\}]*\}",
            self.css,
            flags=re.IGNORECASE,
        )
        if hidden_switch_input is None:
            self.skipTest("the client has no visually hidden custom switch input")
        visible_focus_rule = re.search(
            r"(?:\.switch\s+input:focus-visible\s*\+[^\{]+|\.switch:focus-within)\s*\{([^\}]*)\}",
            self.css,
            flags=re.IGNORECASE,
        )
        self.assertIsNotNone(
            visible_focus_rule,
            "an opacity:0 switch input needs a focus-visible/focus-within rule on its visible track",
        )
        self.assertRegex(
            visible_focus_rule.group(1).casefold(),
            r"\b(?:border(?:-color)?|box-shadow|outline)\s*:",
            "the custom switch focus rule needs a visible outline, border, or shadow",
        )

    def test_static_artifacts_do_not_reference_network_origins(self) -> None:
        failures: list[str] = []
        local_asset_references: list[tuple[Element, str, str]] = []
        for element in self.parser.elements:
            for attribute in URL_ATTRIBUTES:
                value = element.attrs.get(attribute)
                if value and is_external_url(value):
                    failures.append(f"{element.location()} {attribute}={value!r}")
            for value in srcset_urls(element.attrs.get("srcset", "")):
                if is_external_url(value):
                    failures.append(f"{element.location()} srcset={value!r}")

            rel = set(element.attrs.get("rel", "").casefold().split())
            if element.tag == "link" and rel.intersection(
                {"icon", "manifest", "modulepreload", "preload", "stylesheet"}
            ):
                local_asset_references.append(
                    (element, "href", element.attrs.get("href", ""))
                )
            if element.tag == "script" and element.attrs.get("src"):
                local_asset_references.append(
                    (element, "src", element.attrs["src"])
                )
            if element.tag in {
                "audio",
                "embed",
                "iframe",
                "img",
                "source",
                "track",
                "video",
            } and element.attrs.get("src"):
                local_asset_references.append(
                    (element, "src", element.attrs["src"])
                )
            if element.tag == "video" and element.attrs.get("poster"):
                local_asset_references.append(
                    (element, "poster", element.attrs["poster"])
                )

        for element, attribute, value in local_asset_references:
            if not value or is_external_url(value):
                continue
            parsed = urlsplit(value)
            if parsed.scheme in {"blob", "data"} or not parsed.path:
                continue
            candidate = (WEB_ROOT / parsed.path.lstrip("/")).resolve()
            if not candidate.is_relative_to(WEB_ROOT.resolve()) or not candidate.is_file():
                failures.append(
                    f"missing or escaping local asset at {element.location()} "
                    f"{attribute}={value!r}"
                )

        for match in re.finditer(r"url\(\s*([^\)]+?)\s*\)", self.css, re.IGNORECASE):
            value = match.group(1)
            if is_external_url(value):
                failures.append(f"CSS url({value})")

        text_suffixes = {".css", ".html", ".js", ".json", ".svg"}
        network_literal = re.compile(r"(?i)(?:https?|wss?|ftp):\\?/\\?/")
        protocol_relative_literal = re.compile(
            r'''(?i)(?:["'(=,:]\s*)//[a-z0-9]'''
        )
        for path in sorted(WEB_ROOT.rglob("*")):
            if not path.is_file() or path.suffix.casefold() not in text_suffixes:
                continue
            content = path.read_text(encoding="utf-8")
            content_without_namespaces = content
            for namespace in NON_FETCH_NAMESPACE_LITERALS:
                content_without_namespaces = content_without_namespaces.replace(
                    namespace, ""
                )
            if network_literal.search(content_without_namespaces):
                failures.append(f"network URL literal in {path.relative_to(WEB_ROOT)}")
            if protocol_relative_literal.search(content_without_namespaces):
                failures.append(
                    f"protocol-relative URL literal in {path.relative_to(WEB_ROOT)}"
                )

        self.assertFalse(
            failures,
            "the local client must not load assets or contact network origins:\n"
            + "\n".join(failures),
        )


if __name__ == "__main__":
    unittest.main(verbosity=0)
