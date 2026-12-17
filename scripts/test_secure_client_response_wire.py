from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import validate_secure_client_response_wire as wire


ROOT = Path(__file__).resolve().parents[1]
TOKEN = b"\x51" * 16


def head(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24: return bytes((prefix | value,))
    if value <= 0xff: return bytes((prefix | 24, value))
    if value <= 0xffff: return bytes((prefix | 25,)) + value.to_bytes(2, "big")
    if value <= 0xffffffff: return bytes((prefix | 26,)) + value.to_bytes(4, "big")
    return bytes((prefix | 27,)) + value.to_bytes(8, "big")


def uint(value: int) -> bytes: return head(0, value)
def bstr(value: bytes) -> bytes: return head(2, len(value)) + value
def text(value: str) -> bytes:
    raw = value.encode(); return head(3, len(raw)) + raw
def array(values: list[bytes]) -> bytes: return head(4, len(values)) + b"".join(values)
def mapping(values: list[tuple[int, bytes]]) -> bytes:
    return head(5, len(values)) + b"".join(uint(k) + v for k, v in values)
def boolean(value: bool) -> bytes: return b"\xf5" if value else b"\xf4"
def reference(kind: int, tag: int = 1) -> bytes:
    return bstr(bytes((kind,)) + tag.to_bytes(16, "big"))


def envelope(domain: bytes, fields: list[tuple[int, bytes]]) -> bytes:
    return mapping([(0, bstr(domain)), (1, uint(1)), (2, bstr(TOKEN)), *fields])


def view(kind: int, variant: int = 0) -> bytes:
    ref = reference
    if kind == 1:
        return mapping([(0, array([mapping([(0, ref(1)), (1, uint(1))])]))])
    if kind == 2: return mapping([(0, uint(3))])
    if kind == 3: return mapping([(0, uint(3)), (1, uint(1))])
    if kind == 4: return mapping([(0, uint(3)), (1, uint(1))])
    if kind == 5: return mapping([(0, bstr(TOKEN)), (1, uint(1)), (2, uint(3))])
    if kind == 6: return mapping([(0, uint(1))])
    if kind == 7: return mapping([(0, ref(8)), (1, bstr(b"\0" * 32)), (2, uint(0))])
    if kind == 8: return mapping([(0, ref(2)), (1, uint(1))])
    if kind == 9: return mapping([(0, ref(3)), (1, ref(2))])
    message = mapping([(0, uint(1)), (1, uint(1)), (2, text("body")), (3, ref(13))])
    if kind == 10:
        values = [(0, ref(3)), (1, array([message]))]
        if variant: values.append((2, ref(4)))
        return mapping(values)
    if kind == 11:
        values = [(0, ref(3)), (1, text("query")), (2, array([message]))]
        if variant: values.append((3, ref(4)))
        return mapping(values)
    if kind == 12: return mapping([(0, ref(5)), (1, ref(3)), (2, text("draft"))])
    if kind == 13: return mapping([(0, ref(6)), (1, uint(1)), (2, uint(1))])
    if kind == 14: return mapping([(0, bstr(TOKEN)), (1, uint(1)), (2, ref(6)), (3, uint(1))])
    if kind == 15: return mapping([(0, ref(7)), (1, uint(1)), (2, uint(1))])
    if kind == 16:
        return mapping([(0, ref(8)), (1, bstr(b"\0" * 32)), (2, bstr(b"\1" * 32)), (3, bstr(b"\2" * 32)), (4, uint(1)), (5, array([ref(3, 1), ref(3, 2)])), (6, uint(0)), (7, uint(2)), (8, uint(0)), (9, uint(0))])
    if kind in (17, 19): return mapping([(0, ref(6)), (1, uint(1)), (2, uint(1))])
    if kind == 18: return mapping([(0, ref(8)), (1, ref(12)), (2, bstr(b"\0" * 32)), (3, boolean(False))])
    if kind == 20: return mapping([(0, ref(8)), (1, ref(13)), (2, ref(3)), (3, text("")), (4, uint(0))])
    if kind == 21: return mapping([(0, ref(6)), (1, uint(1)), (2, uint(1)), (3, uint(0))])
    if kind == 22: return mapping([(0, uint(1)), (1, uint(1)), (2, uint(1)), (3, uint(1)), (4, uint(1)), (5, uint(1)), (6, uint(3))])
    if kind == 23:
        if variant == 1: return mapping([(0, uint(1)), (1, ref(1))])
        if variant == 2: return mapping([(0, uint(2)), (2, ref(3))])
        return mapping([(0, uint(3))])
    if kind == 24: return mapping([(0, uint(3)), (1, boolean(False))])
    if kind == 25: return mapping([(0, ref(6)), (1, uint(1))])
    if kind == 26:
        entry = mapping([(0, ref(3)), (1, uint(1)), (2, bstr(b"\0" * 32))])
        values = [(0, array([entry]))]
        if variant: values.append((1, ref(4, 2)))
        return mapping(values)
    if kind == 27: return mapping([(0, ref(9)), (1, uint(1)), (2, uint(1)), (3, boolean(True))])
    if kind == 28: return mapping([(0, array([mapping([(0, ref(14)), (1, uint(1)), (2, bstr(b"p" * 32)), (3, uint(1))])]))])
    if kind == 29: return mapping([(0, ref(8)), (1, ref(14)), (2, bstr(b"p" * 32))])
    if kind == 30: return mapping([(0, ref(14))])
    if kind == 31: return mapping([(0, ref(10)), (1, bstr(b"d" * 32)), (2, uint((1 << 64) - 1))])
    if kind == 32: return mapping([(0, ref(15)), (1, uint(0)), (2, uint(1)), (3, bstr(b"x")), (4, boolean(True))])
    raise AssertionError(kind)


def response(kind: int, body: bytes | None = None) -> bytes:
    if body is None:
        bodies = {
            1: mapping([(0, uint(1)), (1, uint(1)), (2, uint(1))]),
            2: mapping([(0, uint(1)), (1, uint(1)), (2, reference(7))]),
            3: mapping([(0, uint(1)), (1, uint(1)), (2, reference(7)), (3, bstr(TOKEN)), (4, uint(1)), (5, uint(1))]),
            4: mapping([(0, uint(1)), (1, uint(1)), (2, bstr(TOKEN)), (3, uint(1)), (4, uint(1))]),
            5: mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(1)), (5, view(1))]),
            6: mapping([(0, uint(1)), (1, uint(1))]),
            7: mapping([(0, bstr(TOKEN)), (1, uint(2)), (2, bstr(TOKEN)), (3, uint(24)), (4, uint(1))]),
            8: mapping([(0, bstr(TOKEN)), (1, uint(2)), (2, uint(1))]),
            9: mapping([(0, uint(1)), (1, uint(3)), (2, boolean(False))]),
            10: mapping([(0, uint(1)), (1, uint(2)), (2, uint(1))]),
        }
        body = bodies[kind]
    return envelope(next(k for k, v in wire.DOMAINS.items() if v == "response"), [(3, uint(kind)), (4, body)])


def control(kind: int, body: bytes | None = None) -> bytes:
    if body is None:
        if kind in (1, 2, 4): body = mapping([(0, bstr(TOKEN))])
        elif kind == 3: body = mapping([(0, reference(7)), (1, bstr(TOKEN))])
        else: body = mapping([(0, reference(6))])
    return envelope(next(k for k, v in wire.DOMAINS.items() if v == "control"), [(3, uint(1)), (4, uint(kind)), (5, body)])


def hello(role: int, lane: int) -> bytes:
    return envelope(next(k for k, v in wire.DOMAINS.items() if v == "hello"), [(3, uint(role)), (4, uint(lane)), (5, uint(1))])


class SecureClientResponseWireTests(unittest.TestCase):
    def setUp(self) -> None:
        for target in ("socket.socket", "socket.create_connection",
                       "subprocess.Popen", "subprocess.run"):
            patcher = mock.patch(target, side_effect=AssertionError("offline response oracle"))
            patcher.start()
            self.addCleanup(patcher.stop)

    def bad(self, value: bytes, **limits: int) -> None:
        with self.assertRaisesRegex(wire.WireError, "^secure-client-response-wire-invalid$"):
            wire.decode(value, **limits)

    def test_history_progress_has_closed_relational_bounds(self) -> None:
        for received, total, complete, valid in (
            (0, 1, False, True), (147_456, 147_456, True, True),
            (1, 1, False, True), (0, 1, True, False), (2, 1, False, False),
            (0, 0, False, False), (0, 147_457, False, False),
        ):
            payload = mapping([(0, reference(9)), (1, uint(received)),
                               (2, uint(total)), (3, boolean(complete))])
            candidate = response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)),
                (2, uint(1)), (3, uint(100)), (4, uint(27)), (5, payload)]))
            if valid:
                self.assertEqual(wire.decode(candidate)[0], "response")
            else:
                self.bad(candidate)

    def test_conversation_pages_enforce_bounds_identity_uniqueness_and_cursor_separation(self) -> None:
        def entry(ordinal: int, tag: int, peer: int, kind: int = 3) -> bytes:
            return mapping([(0, reference(kind, tag)), (1, uint(ordinal)),
                            (2, bstr(bytes((peer,)) * 32))])

        def delivered(entries: list[bytes], cursor: bytes | None = None) -> bytes:
            fields = [(0, array(entries))]
            if cursor is not None:
                fields.append((1, cursor))
            return response(5, mapping([
                (0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)),
                (4, uint(26)), (5, mapping(fields)),
            ]))

        for count in (0, 1, 32, 33):
            entries = [entry(i + 1, i + 1, i) for i in range(count)]
            for cursor in (None, reference(4, 99)):
                value = delivered(entries, cursor)
                if count <= 32:
                    self.assertEqual(wire.decode(value), ("response", 5))
                else:
                    self.bad(value)
                if count > 1:
                    self.bad(value, max_page_items=count - 1)
        for entries in (
            [entry(1, 1, 1), entry(2, 1, 2)],
            [entry(1, 1, 1), entry(2, 2, 1)],
            [entry(2, 1, 1), entry(1, 2, 2)],
            [entry(1, 1, 1), entry(1, 2, 2)],
            [entry(0, 1, 1)], [entry(33, 1, 1)],
            [entry(1, 0, 1)], [entry(1, 1, 1, 2)],
        ):
            self.bad(delivered(entries))
        for cursor in (reference(4, 1), reference(3, 99), b"\xf6", bstr(b"")):
            self.bad(delivered([entry(1, 1, 1)], cursor))
        continued = delivered([entry(1, 1, 0)], reference(4, 99))
        for end in range(len(continued)):
            self.bad(continued[:end])

    def test_all_records_controls_hellos_and_views_have_independent_positive_shapes(self) -> None:
        for kind in range(1, 11): self.assertEqual(wire.decode(response(kind)), ("response", kind))
        for kind in range(1, 6): self.assertEqual(wire.decode(control(kind)), ("control", kind))
        for role in (1, 2):
            for lane in (1, 2): self.assertEqual(wire.decode(hello(role, lane)), ("hello", (role - 1) * 2 + lane))
        for kind in range(1, 33):
            candidate = response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(kind)), (5, view(kind))]))
            self.assertEqual(wire.decode(candidate), ("response", 5), kind)

    def test_optional_cursor_and_navigation_shapes_are_exact(self) -> None:
        for kind in (10, 11):
            for variant in (0, 1):
                self.assertEqual(wire.decode(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(kind)), (5, view(kind, variant))]))), ("response", 5))
        for variant in (0, 1, 2):
            self.assertEqual(wire.decode(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(23)), (5, view(23, variant))]))), ("response", 5))
        self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(23)), (5, mapping([(0, uint(3)), (1, reference(1))]))])))

    def test_terminal_command_effect_refusal_relations(self) -> None:
        def terminal(command: int, completion: int, effect: int, refusal: bool) -> bytes:
            fields = [(0, uint(1)), (1, uint(command)), (2, reference(7)), (3, bstr(TOKEN)), (4, uint(completion)), (5, uint(effect))]
            if refusal: fields.append((6, uint(1)))
            return response(3, mapping(fields))
        for candidate in (terminal(1, 1, 1, False), terminal(3, 1, 3, False), terminal(1, 2, 1, True), terminal(3, 2, 2, True)):
            wire.decode(candidate)
        for candidate in (terminal(1, 1, 3, False), terminal(3, 1, 1, False), terminal(1, 1, 1, True), terminal(1, 2, 1, False)):
            self.bad(candidate)

    def test_view_ready_observation_and_terminal_state_relations(self) -> None:
        self.bad(response(4, mapping([(0, uint(1)), (1, uint(1)), (2, bstr(TOKEN)), (3, uint(2)), (4, uint(1))])))
        for wrong in (1, 23):
            self.bad(response(7, mapping([(0, bstr(TOKEN)), (1, uint(2)), (2, bstr(TOKEN)), (3, uint(wrong)), (4, uint(1))])))
        self.bad(response(9, mapping([(0, uint(1)), (1, uint(3)), (2, boolean(True))])))
        self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(24)), (5, mapping([(0, uint(3)), (1, boolean(True))]))])))

    def test_control_receipt_release_resource_and_sequence_relations(self) -> None:
        for body in (mapping([(0, uint(1)), (1, uint(1)), (2, uint(2))]), mapping([(0, uint(1)), (1, uint(4)), (2, uint(1))])):
            self.bad(response(10, body))
        self.bad(control(5, mapping([(0, reference(7))])))
        self.bad(response(7, mapping([(0, bstr(TOKEN)), (1, uint(1)), (2, bstr(TOKEN)), (3, uint(24)), (4, uint(1))])))

    def test_profile_message_recovery_diagnostic_and_cancellation_relations(self) -> None:
        duplicate_profiles = mapping([(0, array([mapping([(0, reference(1, 1)), (1, uint(1))]), mapping([(0, reference(1, 1)), (1, uint(2))])]))])
        self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(1)), (5, duplicate_profiles)])))
        peer_owned = mapping([(0, uint(1)), (1, uint(2)), (2, text("x")), (3, reference(13))])
        self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(10)), (5, mapping([(0, reference(3)), (1, array([peer_owned]))]))])))
        bad_range = mapping([
            (0, reference(8)), (1, bstr(b"\0" * 32)),
            (2, array([reference(3, 1), reference(3, 2)])),
            (3, uint(2)), (4, uint(1)), (5, uint(0)), (6, uint(0)),
        ])
        self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(16)), (5, bad_range)])))
        diagnostic = mapping([(0, uint(0)), (1, uint(2)), (2, uint(1)), (3, uint(0)), (4, uint(0)), (5, uint(0)), (6, uint(1))])
        self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(22)), (5, diagnostic)])))
        for disposition, effect in ((1, 3), (2, 2), (4, 1)):
            candidate = mapping([(0, reference(7)), (1, uint(disposition)), (2, uint(effect))])
            self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(15)), (5, candidate)])))

    def test_exact_page_text_profile_and_recovery_boundaries(self) -> None:
        messages = [mapping([(0, uint(i)), (1, uint(1)), (2, text("x"))]) for i in range(1, 65)]
        page = mapping([(0, reference(3)), (1, array(messages))])
        framed = response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(10)), (5, page)]))
        self.assertEqual(wire.decode(framed), ("response", 5))
        self.bad(framed, max_page_items=63)
        duplicate = mapping([(0, reference(3)), (1, array([messages[0], messages[0]]))])
        self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(10)), (5, duplicate)])))
        draft = mapping([(0, reference(5)), (1, reference(3)), (2, text("x" * 8192))])
        self.assertEqual(wire.decode(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(12)), (5, draft)]))), ("response", 5))
        too_long = mapping([(0, reference(5)), (1, reference(3)), (2, text("x" * 8193))])
        self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(12)), (5, too_long)])))
        refs = [reference(3, i) for i in range(1, 33)]
        recovery = mapping([(0, reference(8)), (1, bstr(b"\0" * 32)), (2, bstr(b"\1" * 32)), (3, bstr(b"\2" * 32)), (4, uint(1)), (5, array(refs)), (6, uint(0)), (7, uint(0)), (8, uint(0)), (9, uint(0))])
        self.assertEqual(wire.decode(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(16)), (5, recovery)]))), ("response", 5))
        reversed_recovery = recovery.replace(array(refs), array(list(reversed(refs))))
        self.bad(response(5, mapping([(0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)), (3, uint(1)), (4, uint(16)), (5, reversed_recovery)])))

    def test_noncanonical_wrong_types_domains_keys_and_all_truncations_refuse(self) -> None:
        good = response(1)
        for end in range(len(good)): self.bad(good[:end])
        mutations = (good + b"\0", b"\xbf" + good[1:], b"\xd8\x00" + good, good.replace(uint(1), b"\x18\x01", 1), good.replace(bstr(TOKEN), bstr(b"\0" * 16), 1), good.replace(uint(3), text("x"), 1), good.replace(uint(0), uint(1), 1), b"{}")
        for value in mutations: self.bad(value)

    def test_caller_limits_are_closed_and_boolean_is_not_integer(self) -> None:
        good = response(1)
        for kwargs in ({"max_record_bytes": len(good) - 1}, {"max_record_bytes": True}, {"max_text_bytes": 0}, {"max_page_items": 65}, {"max_page_items": True}): self.bad(good, **kwargs)
        invalid_bool = response(9, mapping([(0, uint(1)), (1, uint(3)), (2, uint(1))]))
        self.bad(invalid_bool)

    def test_lower_text_limit_reaches_drafts_and_each_page_body_only(self) -> None:
        def delivered(kind: int, payload: bytes) -> bytes:
            return response(5, mapping([
                (0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)),
                (3, uint(1)), (4, uint(kind)), (5, payload),
            ]))
        for kind, length in ((10, 4), (11, 4), (12, 5)):
            candidate = delivered(kind, view(kind))
            self.assertEqual(wire.decode(candidate, max_text_bytes=length), ("response", 5))
            self.bad(candidate, max_text_bytes=length - 1)
        # Query and deletion preview retain their independent 256-byte caps.
        query = mapping([(0, reference(3)), (1, text("query")), (2, array([]))])
        self.assertEqual(wire.decode(delivered(11, query), max_text_bytes=1), ("response", 5))
        preview = mapping([
            (0, reference(8)), (1, reference(13)), (2, reference(3)),
            (3, text("preview")), (4, uint(0)),
        ])
        self.assertEqual(wire.decode(delivered(20, preview), max_text_bytes=1), ("response", 5))

    def test_recovery_range_checks_order_without_changing_the_selection_keys(self) -> None:
        for start, end in ((0, 0), (0, 1), (1, 1), (2, 1), ((1 << 64) - 1, (1 << 64) - 1)):
            payload = mapping([
                (0, reference(8)), (1, bstr(b"\0" * 32)),
                (2, bstr(b"\1" * 32)), (3, bstr(b"\2" * 32)), (4, uint(1)),
                (5, array([reference(3)])), (6, uint(start)), (7, uint(end)),
                (8, uint(0)), (9, uint(0)),
            ])
            candidate = response(5, mapping([
                (0, uint(1)), (1, bstr(TOKEN)), (2, uint(1)),
                (3, uint(1)), (4, uint(16)), (5, payload),
            ]))
            if start <= end:
                self.assertEqual(wire.decode(candidate), ("response", 5))
            else:
                self.bad(candidate)

    def test_registry_is_exact_not_dynamic_parser_authority(self) -> None:
        raw = (ROOT / "docs/schemas/secure-client-response-v1/registry.v1.json").read_bytes()
        wire._registry(raw)
        changed = json.loads(raw)
        changed["max_control_bytes"] = 1025
        with self.assertRaises(wire.WireError): wire._registry(json.dumps(changed).encode())
        with self.assertRaises(wire.WireError): wire._registry(b"[" * 9 + b"]" * 9)
        cddl = (ROOT / "docs/schemas/secure-client-response-v1/response-v1.cddl").read_bytes()
        wire._cddl(cddl)
        with self.assertRaises(wire.WireError): wire._cddl(cddl + b" ")

    def test_published_vector_grammar_counts_lines_and_dispositions_are_fixed(self) -> None:
        raw = (ROOT / "docs/schemas/secure-client-response-v1/vectors.v1.txt").read_bytes()
        wire._vectors(raw)
        lines = raw.splitlines(keepends=True)
        first_data = next(i for i, line in enumerate(lines) if line.startswith(b"ok|"))
        second_data = next(i for i, line in enumerate(lines[first_data + 1:], first_data + 1) if line.startswith((b"ok|", b"bad|")))
        first_label = lines[first_data].split(b"|", 2)[1]
        duplicate = list(lines)
        parts = duplicate[second_data].split(b"|", 2)
        duplicate[second_data] = parts[0] + b"|" + first_label + b"|" + parts[2]
        mutations = (
            raw.replace(lines[0], b"# wrong\n", 1),
            b"".join(lines[:first_data] + lines[first_data + 1:]),
            b"".join(duplicate),
            raw + b"#\n" * wire.MAX_VECTOR_LINES,
            raw + b"#" * (wire.MAX_VECTOR_LINE_BYTES + 1),
        )
        for candidate in mutations:
            with self.assertRaises(wire.WireError): wire._vectors(candidate)

    def test_checked_in_vectors_and_cli(self) -> None:
        wire.validate(ROOT)
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr): result = wire.main([])
        self.assertEqual(result, 0); self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(stdout.getvalue(), "secure-client-response-wire: valid syntax evidence; runtime unavailable\n")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr := io.StringIO()): result = wire.main(["--root", "private-path"])
        self.assertEqual(result, 1); self.assertEqual(stderr.getvalue(), "secure-client-response-wire: invalid\n")

    def test_regular_reader_refuses_special_and_backend_failures(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); file = root / "file"; file.write_bytes(b"x"); link = root / "link"; link.symlink_to(file); fifo = root / "fifo"; os.mkfifo(fifo)
            for candidate in (root, link, fifo):
                with self.assertRaises(wire.WireError): wire._read_regular(candidate, 8)
            with mock.patch.object(wire.os, "read", side_effect=OSError("private")):
                with self.assertRaisesRegex(wire.WireError, "^secure-client-response-wire-invalid$"): wire._read_regular(file, 8)


if __name__ == "__main__":
    unittest.main()
