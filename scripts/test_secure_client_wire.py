from __future__ import annotations

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import validate_secure_client_wire as wire


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_ROOT = ROOT / "docs" / "schemas" / "secure-client-v1"


def head(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24:
        return bytes((prefix | value,))
    if value <= 0xFF:
        return bytes((prefix | 24, value))
    if value <= 0xFFFF:
        return bytes((prefix | 25,)) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes((prefix | 26,)) + value.to_bytes(4, "big")
    return bytes((prefix | 27,)) + value.to_bytes(8, "big")


def uint(value: int) -> bytes:
    return head(0, value)


def bstr(value: bytes) -> bytes:
    return head(2, len(value)) + value


def text(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return head(3, len(encoded)) + encoded


def array(values: list[bytes]) -> bytes:
    return head(4, len(values)) + b"".join(values)


def mapping(fields: list[tuple[int, bytes]]) -> bytes:
    return head(5, len(fields)) + b"".join(uint(key) + value for key, value in fields)


def reference(kind: int, tag: int = 1) -> bytes:
    return bstr(bytes((kind,)) + tag.to_bytes(16, "big"))


def arguments(command: int) -> bytes:
    if command in (1, 3, 4, 5, 6, 7, 8, 25):
        return mapping([])
    if command == 35:
        return mapping([(0, uint(1))])
    if command == 2:
        return mapping([(0, reference(1))])
    if command == 9:
        return mapping([(0, bstr(b"invite")), (1, reference(9))])
    if command in (10, 20, 22, 24):
        return mapping([(0, reference(8))])
    if command == 11:
        return mapping([(0, reference(2))])
    if command == 12:
        return mapping([(0, reference(3)), (1, uint(16))])
    if command == 13:
        return mapping([(0, reference(3)), (1, text("query")), (2, uint(16))])
    if command == 14:
        return mapping([(0, reference(3)), (1, text("draft"))])
    if command == 15:
        return mapping([(0, reference(5))])
    if command in (16, 18):
        return mapping([(0, reference(6))])
    if command == 17:
        return mapping([(0, reference(7))])
    if command == 19:
        return mapping(
            [
                (0, reference(10)),
                (1, array([reference(3, 1), reference(3, 2)])),
                (2, reference(11)),
            ]
        )
    if command == 21:
        return mapping([(0, reference(12))])
    if command == 23:
        return mapping([(0, reference(13))])
    if command == 26:
        return mapping([(0, text("action"))])
    if command == 27:
        return mapping([(0, uint(32)), (1, reference(4))])
    if command == 28: return mapping([(0, uint(147456))])
    if command == 29: return mapping([(0, reference(9)), (1, uint(0)), (2, bstr(b"chunk"))])
    if command == 30: return mapping([(0, reference(9))])
    if command == 31: return mapping([(0, reference(4))])
    if command == 32: return mapping([(0, reference(14))])
    if command == 33: return mapping([(0, reference(8))])
    if command == 34: return mapping([(0, bstr(b"offer"))])
    if command == 36: return mapping([(0, reference(15)), (1, uint(0))])
    if command == 37: return mapping([(0, reference(15))])
    raise AssertionError(command)


def record(
    command: int,
    args: bytes | None = None,
    *,
    domain: bytes = wire.DOMAIN,
    attachment: bytes = b"\x01" * 16,
    request_id: int = 1,
) -> bytes:
    return mapping(
        [
            (0, bstr(domain)),
            (1, uint(1)),
            (2, bstr(attachment)),
            (3, uint(request_id)),
            (4, uint(command)),
            (5, arguments(command) if args is None else args),
        ]
    )


def vector_bytes() -> bytes:
    lines = ["# wobbegong-secure-client-command-vectors-v1"]
    for command in range(1, 38):
        lines.append(f"ok|command-{command:02d}|{record(command).hex()}")
        if command == 35:
            response = record(35, mapping([(0, uint(2))]))
            lines.append(f"ok|issue-contact-invitation-response|{response.hex()}")
    lines.append("bad|empty-record|")
    return ("\n".join(lines) + "\n").encode()


class SecureClientWireTests(unittest.TestCase):
    def assert_bad(self, value: bytes, **limits: int) -> None:
        with self.assertRaisesRegex(wire.WireError, r"^secure-client-wire-invalid$"):
            wire.decode(value, **limits)

    def test_conversation_discovery_request_count_and_cursor_are_closed(self) -> None:
        for count in (0, 1, 32, 33, 64, 255):
            for continued in (False, True):
                fields = [(0, uint(count))]
                if continued:
                    fields.append((1, reference(4)))
                candidate = record(27, mapping(fields))
                if 1 <= count <= 32:
                    self.assertEqual(wire.decode(candidate), 27)
                else:
                    self.assert_bad(candidate)
        for kind in range(1, 15):
            if kind != 4:
                self.assert_bad(record(27, mapping([(0, uint(1)), (1, reference(kind))])))
        for value in (b"\xf6", bstr(b""), bstr(b"\x04" + b"\0" * 16)):
            self.assert_bad(record(27, mapping([(0, uint(1)), (1, value)])))

    def test_contact_invitation_direction_is_required_and_closed(self) -> None:
        for direction in (1, 2):
            self.assertEqual(
                wire.decode(record(35, mapping([(0, uint(direction))]))), 35
            )
        for fields in ([], [(0, uint(0))], [(0, uint(3))], [(1, uint(1))]):
            self.assert_bad(record(35, mapping(fields)))

    def test_history_import_lengths_offsets_and_reference_kinds(self) -> None:
        for length in (0, 1, 147_456, 147_457, 1 << 32):
            candidate = record(28, mapping([(0, uint(length))]))
            if 1 <= length <= 147_456:
                self.assertEqual(wire.decode(candidate), 28)
            else:
                self.assert_bad(candidate)
        for offset, size, valid in ((0, 0, False), (0, 32_768, True),
                                    (0, 32_769, False), (147_455, 1, True),
                                    (147_455, 2, False), (1 << 32, 1, False)):
            candidate = record(29, mapping([(0, reference(9)), (1, uint(offset)),
                                             (2, bstr(b"x" * size))]))
            if valid:
                self.assertEqual(wire.decode(candidate), 29)
            else:
                self.assert_bad(candidate)
        for kind in range(1, 15):
            if kind != 9:
                self.assert_bad(record(30, mapping([(0, reference(kind))])))

    def test_every_command_has_one_independent_positive_shape(self) -> None:
        for command in range(1, 38):
            with self.subTest(command=command):
                self.assertEqual(wire.decode(record(command)), command)

    def test_wrong_argument_map_shapes_types_and_reference_kinds_refuse(self) -> None:
        expected_kinds = {
            2: 1,
            10: 8,
            11: 2,
            15: 5,
            16: 6,
            17: 7,
            18: 6,
            20: 8,
            21: 12,
            22: 8,
            23: 13,
            24: 8,
        }
        for command, kind in expected_kinds.items():
            with self.subTest(command=command):
                self.assert_bad(record(command, mapping([(0, reference(kind % 13 + 1))])))
                self.assert_bad(record(command, mapping([(0, text("not-a-reference"))])))
                self.assert_bad(record(command, mapping([])))
                self.assert_bad(
                    record(command, mapping([(0, reference(kind)), (1, uint(1))]))
                )
        for command in (1, 3, 4, 5, 6, 7, 8, 25):
            with self.subTest(empty_command=command):
                self.assert_bad(record(command, mapping([(0, uint(1))])))

    def test_reference_length_zero_opaque_and_kind_are_strict(self) -> None:
        self.assert_bad(record(2, mapping([(0, bstr(b"\x01" + b"\x01" * 15))])))
        self.assert_bad(record(2, mapping([(0, bstr(b"\x01" + b"\x01" * 17))])))
        self.assert_bad(record(2, mapping([(0, bstr(b"\x01" + b"\x00" * 16))])))
        self.assert_bad(record(2, mapping([(0, reference(2))])))
        self.assert_bad(record(2, mapping([(0, b"\x81" + reference(1))])))

    def test_verify_contact_invite_and_history_fields_are_exact(self) -> None:
        self.assertEqual(
            wire.decode(record(9, mapping([(0, bstr(b"x" * 512)), (1, reference(9))]))),
            9,
        )
        for invite in (b"", b"x" * 513):
            self.assert_bad(record(9, mapping([(0, bstr(invite)), (1, reference(9))])))
        self.assert_bad(record(9, mapping([(0, text("invite")), (1, reference(9))])))
        self.assert_bad(record(9, mapping([(0, bstr(b"x")), (1, reference(8))])))

    def test_optional_page_cursors_have_only_absent_or_typed_forms(self) -> None:
        read_without = mapping([(0, reference(3)), (1, uint(64))])
        read_with = mapping([(0, reference(3)), (1, uint(1)), (2, reference(4))])
        search_without = mapping([(0, reference(3)), (1, text("q")), (2, uint(64))])
        search_with = mapping(
            [(0, reference(3)), (1, text("q")), (2, uint(1)), (3, reference(4))]
        )
        for command, args in ((12, read_without), (12, read_with), (13, search_without), (13, search_with)):
            self.assertEqual(wire.decode(record(command, args)), command)
        self.assert_bad(record(12, mapping([(0, reference(3)), (1, uint(1)), (2, b"\xf6")])))
        self.assert_bad(record(12, mapping([(0, reference(3)), (1, uint(1)), (2, reference(3))])))
        self.assert_bad(record(13, mapping([(0, reference(3)), (1, text("q")), (2, uint(1)), (3, bstr(b""))])))
        for count in (0, 65):
            self.assert_bad(record(12, mapping([(0, reference(3)), (1, uint(count))])))
            self.assert_bad(record(13, mapping([(0, reference(3)), (1, text("q")), (2, uint(count))])))

    def test_recovery_count_kinds_and_strict_opaque_order(self) -> None:
        def recovery(items: list[bytes], candidate: int = 10, range_kind: int = 11) -> bytes:
            return mapping(
                [(0, reference(candidate)), (1, array(items)), (2, reference(range_kind))]
            )

        maximum = [reference(3, tag) for tag in range(1, 33)]
        self.assertEqual(wire.decode(record(19, recovery(maximum))), 19)
        for items in ([], maximum + [reference(3, 33)]):
            self.assert_bad(record(19, recovery(items)))
        self.assert_bad(record(19, recovery([reference(3, 2), reference(3, 1)])))
        self.assert_bad(record(19, recovery([reference(3, 1), reference(3, 1)])))
        self.assert_bad(record(19, recovery([reference(2, 1)])))
        self.assert_bad(record(19, recovery([reference(3, 1)], candidate=9)))
        self.assert_bad(record(19, recovery([reference(3, 1)], range_kind=10)))
        indefinite = mapping([(0, reference(10)), (1, b"\x9f" + reference(3) + b"\xff"), (2, reference(11))])
        self.assert_bad(record(19, indefinite))

    def test_utf8_byte_bounds_controls_and_no_normalization_requirement(self) -> None:
        for body in ("\x00\n\t", "é" * 4_096, "e\u0301" * 2_730, "🙂" * 2_048):
            with self.subTest(body_bytes=len(body.encode())):
                self.assertEqual(
                    wire.decode(record(14, mapping([(0, reference(3)), (1, text(body))]))),
                    14,
                )
        for body in ("", "x" * 8_193):
            self.assert_bad(record(14, mapping([(0, reference(3)), (1, text(body))])))
        invalid = mapping([(0, reference(3)), (1, b"\x61\xff")])
        self.assert_bad(record(14, invalid))
        self.assertEqual(
            wire.decode(record(13, mapping([(0, reference(3)), (1, text("q" * 256)), (2, uint(1))]))),
            13,
        )
        self.assert_bad(record(13, mapping([(0, reference(3)), (1, text("q" * 257)), (2, uint(1))])))
        self.assertEqual(wire.decode(record(26, mapping([(0, text("a" * 2_048))]))), 26)
        self.assert_bad(record(26, mapping([(0, text("a" * 2_049))])))

    def test_caller_limits_only_lower_exact_hard_bounds(self) -> None:
        value = record(14, mapping([(0, reference(3)), (1, text("hello"))]))
        self.assertEqual(
            wire.decode(value, max_record_bytes=len(value), max_text_bytes=5), 14
        )
        self.assert_bad(value, max_record_bytes=len(value) - 1, max_text_bytes=5)
        self.assert_bad(value, max_record_bytes=len(value), max_text_bytes=4)
        for record_limit, text_limit in (
            (0, 1),
            (65_537, 1),
            (1, 0),
            (1, 8_193),
            (True, 1),
            (1, False),
        ):
            self.assert_bad(value, max_record_bytes=record_limit, max_text_bytes=text_limit)
        self.assert_bad(b"x" * 65_537)
        self.assert_bad(bytearray(value))  # type: ignore[arg-type]

    def test_shortest_heads_definite_types_and_declared_lengths_are_strict(self) -> None:
        good = record(1)
        nonminimal_reference = b"\x58\x11" + bytes((1,)) + b"\x01" * 16
        nonminimal_text = b"\x78\x01x"
        nonminimal_array = b"\x98\x01" + reference(3)
        variants = [
            b"\xb8\x06" + good[1:],
            mapping([(0, bstr(wire.DOMAIN)), (1, b"\x18\x01"), (2, bstr(b"\x01" * 16)), (3, uint(1)), (4, uint(1)), (5, mapping([]))]),
            mapping([(0, b"\x59\x00" + bytes((len(wire.DOMAIN),)) + wire.DOMAIN), (1, uint(1)), (2, bstr(b"\x01" * 16)), (3, uint(1)), (4, uint(1)), (5, mapping([]))]),
            record(1, b"\xb8\x00"),
            b"\xbf" + good[1:] + b"\xff",
            record(1, b"\xf4"),
            record(1, b"\xf6"),
            record(1, b"\xfa\x00\x00\x00\x00"),
            record(1, b"\xc0\xa0"),
            mapping([(0, b"\x5a\x00\x01\x00\x00"), (1, uint(1)), (2, bstr(b"\x01" * 16)), (3, uint(1)), (4, uint(1)), (5, mapping([]))]),
            record(2, mapping([(0, nonminimal_reference)])),
            record(14, mapping([(0, reference(3)), (1, nonminimal_text)])),
            record(19, mapping([(0, reference(10)), (1, nonminimal_array), (2, reference(11))])),
        ]
        for index, malformed in enumerate(variants):
            with self.subTest(index=index):
                self.assert_bad(malformed)

    def test_root_map_order_duplicates_unknown_fields_and_trailing_refuse(self) -> None:
        fields = [
            (0, bstr(wire.DOMAIN)),
            (1, uint(1)),
            (2, bstr(b"\x01" * 16)),
            (3, uint(1)),
            (4, uint(1)),
            (5, mapping([])),
        ]
        for changed in (
            [fields[1], fields[0], *fields[2:]],
            [fields[0], fields[0], *fields[2:]],
            [*fields, (6, uint(0))],
            fields[:-1],
        ):
            self.assert_bad(mapping(changed))
        self.assert_bad(record(1) + b"\x00")
        for malformed_args in (
            mapping([(1, reference(9)), (0, bstr(b"invite"))]),
            mapping([(0, bstr(b"invite")), (0, reference(9))]),
            mapping([(0, bstr(b"invite")), (2, reference(9))]),
        ):
            self.assert_bad(record(9, malformed_args))

    def test_domain_version_attachment_request_and_command_are_exact(self) -> None:
        self.assert_bad(record(1, domain=b"org.wobbegong.secure-v1"))
        self.assert_bad(json.dumps({"operation": "ListProfiles"}).encode())
        self.assert_bad(record(1, attachment=b"\x00" * 16))
        self.assert_bad(record(1, request_id=0))
        self.assertEqual(wire.decode(record(1, request_id=(1 << 64) - 1)), 1)
        self.assertEqual(
            wire.decode(record(1), max_record_bytes=65_536, max_text_bytes=8_192), 1
        )
        for command in (0, 27):
            raw = mapping(
                [(0, bstr(wire.DOMAIN)), (1, uint(1)), (2, bstr(b"\x01" * 16)), (3, uint(1)), (4, uint(command)), (5, mapping([]))]
            )
            self.assert_bad(raw)
        wrong_version = mapping(
            [(0, bstr(wire.DOMAIN)), (1, uint(2)), (2, bstr(b"\x01" * 16)), (3, uint(1)), (4, uint(1)), (5, mapping([]))]
        )
        self.assert_bad(wrong_version)

    def test_every_truncation_is_rejected_with_one_fixed_error(self) -> None:
        value = record(19)
        self.assertEqual(wire.decode(value), 19)
        for length in range(len(value)):
            with self.subTest(length=length):
                self.assert_bad(value[:length])

    def test_vector_grammar_and_semantic_dispositions(self) -> None:
        self.assertIsNone(wire._vectors(vector_bytes()))
        cases = [
            vector_bytes().replace(b"# wobbegong-secure-client-command-vectors-v1", b"# wrong", 1),
            vector_bytes().replace(b"command-01", b"Command-01", 1),
            vector_bytes().replace(b"command-02", b"command-01", 1),
            vector_bytes().replace(b"bad|empty-record|", b"ok|empty-record|", 1),
            vector_bytes().replace(b"ok|command-01|", b"bad|command-01|", 1),
            vector_bytes().replace(b"bad|empty-record|\n", b"", 1),
            vector_bytes().replace(b"ok|command-26|" + record(26).hex().encode() + b"\n", b"", 1),
            vector_bytes() + b"bad|uppercase|AA\n",
            vector_bytes() + b"bad|odd|a\n",
            vector_bytes() + b"not-a-row\n",
            vector_bytes() + b"bad|oversize|" + (b"00" * 65_538) + b"\n",
        ]
        for index, malformed in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaises(wire.WireError):
                    wire._vectors(malformed)

    def test_synthetic_governance_tree_and_cli_fixed_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schema = root / "docs" / "schemas" / "secure-client-v1"
            schema.mkdir(parents=True)
            (schema / "registry.v1.json").write_text(
                json.dumps(wire.EXPECTED_REGISTRY), encoding="utf-8"
            )
            (schema / "command-v1.cddl").write_text(wire.EXPECTED_CDDL, encoding="utf-8")
            (schema / "vectors.v1.txt").write_bytes(vector_bytes())
            self.assertIsNone(wire.validate(root))
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = wire.main(["--root", str(root)])
            self.assertEqual(result, 0)
            self.assertEqual(stdout.getvalue(), "secure-client-wire: valid command evidence; runtime unavailable\n")
            self.assertEqual(stderr.getvalue(), "")

            (schema / "vectors.v1.txt").write_bytes(b"private-value")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = wire.main(["--root", str(root / "private-token")])
            self.assertEqual(result, 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "secure-client-wire: invalid\n")
            self.assertNotIn("private-token", stderr.getvalue())

    def test_checked_in_vectors_registry_and_cddl(self) -> None:
        self.assertIsNone(wire.validate(ROOT))

    def test_recovery_item_heads_and_count_boundaries_refuse(self) -> None:
        valid = reference(3)
        malformed = (
            b"\x81\x58\x11" + valid[1:],
            b"\x81\x71" + valid[1:],
            b"\x81\x50" + valid[1:],
            b"\x81\x52" + valid[1:],
            b"\x81" + valid + reference(3, 2),
            b"\x82" + valid,
            b"\x81" + valid[:-1],
            head(4, (1 << 64) - 1),
        )
        for items in malformed:
            self.assert_bad(record(19, mapping([
                (0, reference(10)), (1, items), (2, reference(11)),
            ])))

    def test_regular_reader_fragmentation_and_exact_eof(self) -> None:
        original_read = os.read
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixture"
            path.write_bytes(b"abcdef")
            with mock.patch.object(wire.os, "read", side_effect=lambda fd, count: original_read(fd, min(count, 2))) as read:
                self.assertEqual(wire._read_regular(path, 6), b"abcdef")
                self.assertEqual(read.call_count, 4)
            with mock.patch.object(wire.os, "read", return_value=b""):
                with self.assertRaises(wire.WireError):
                    wire._read_regular(path, 6)

    def test_reader_refuses_substitution_before_any_read(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixture"
            path.write_bytes(b"x")
            info = path.stat()
            substituted = SimpleNamespace(st_mode=info.st_mode, st_size=1,
                                          st_dev=info.st_dev, st_ino=info.st_ino + 1)
            with mock.patch.object(wire.os, "fstat", return_value=substituted), mock.patch.object(wire.os, "read") as read:
                with self.assertRaises(wire.WireError):
                    wire._read_regular(path, 1)
                read.assert_not_called()

    def test_reader_refuses_metadata_changes_and_growth(self) -> None:
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixture"
            path.write_bytes(b"x")
            info = path.stat()
            values = {field: getattr(info, field) for field in fields}
            for field in fields:
                changed = SimpleNamespace(**{**values, field: values[field] + 1})
                with self.subTest(field=field), mock.patch.object(wire.os, "fstat", side_effect=[info, changed]):
                    with self.assertRaises(wire.WireError):
                        wire._read_regular(path, 4)
            original_read = os.read
            def grow_then_read(fd: int, count: int) -> bytes:
                with path.open("ab") as stream:
                    stream.write(b"yyyy")
                return original_read(fd, count)
            with mock.patch.object(wire.os, "read", side_effect=grow_then_read) as read:
                with self.assertRaises(wire.WireError):
                    wire._read_regular(path, 4)
                self.assertEqual(read.call_count, 1)

    def test_reader_requires_regular_leaf_flags_and_bounded_maximum(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "fixture"
            path.write_bytes(b"xx")
            link = root / "link"
            link.symlink_to(path)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            for candidate, maximum in ((root, 2), (link, 2), (fifo, 2), (path, 1), (path, 0), (path, True), (path, wire.MAX_VECTOR_BYTES + 1)):
                with mock.patch.object(wire.os, "open") as opened:
                    with self.assertRaises(wire.WireError):
                        wire._read_regular(candidate, maximum)
                    opened.assert_not_called()
            with mock.patch.object(wire.os, "O_NOFOLLOW"):
                del wire.os.O_NOFOLLOW
                with mock.patch.object(wire.os, "open") as opened:
                    with self.assertRaises(wire.WireError):
                        wire._read_regular(path, 2)
                    opened.assert_not_called()

    def test_reader_closes_on_failure_and_redacts_backend_exceptions(self) -> None:
        original_close = os.close
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixture"
            path.write_bytes(b"x")
            for function in ("open", "fstat", "read"):
                with mock.patch.object(wire.os, function, side_effect=OSError("private-backend-value")), mock.patch.object(wire.os, "close", wraps=original_close) as close:
                    with self.assertRaises(wire.WireError) as caught:
                        wire._read_regular(path, 1)
                    self.assertEqual(str(caught.exception), "secure-client-wire-invalid")
                    self.assertTrue(caught.exception.__suppress_context__)
                    self.assertIsNone(caught.exception.__cause__)
                    self.assertEqual(close.call_count, 0 if function == "open" else 1)
            def close_then_fail(fd: int) -> None:
                original_close(fd)
                raise OSError("private-close-value")
            with mock.patch.object(wire.os, "close", side_effect=close_then_fail) as close:
                with self.assertRaises(wire.WireError):
                    wire._read_regular(path, 1)
                close.assert_called_once()

    def test_registry_prescan_bounds_precede_json_tree_construction(self) -> None:
        for data in (b"[" * 9 + b"]" * 9, b" " * 65_537, b"]", bytearray(b"{}")):
            with mock.patch.object(wire.json, "loads") as loads:
                with self.assertRaises(wire.WireError):
                    wire._registry(data)
                loads.assert_not_called()
        for data in (b'{"x":1,"x":2}', b'{"x":NaN}', b"\xff", b"[", b'"escaped \\\" [[[[[[[[["'):
            with self.assertRaises(wire.WireError):
                wire._registry(data)
        valid = json.dumps(wire.EXPECTED_REGISTRY).encode()
        self.assertIsNone(wire._registry(valid))

    def test_vector_size_row_and_line_bounds_and_fixed_cli_failures(self) -> None:
        base = vector_bytes()
        for data in (
            b" " * (wire.MAX_VECTOR_BYTES + 1),
            base + b"#" * (wire.MAX_VECTOR_LINE_BYTES + 1),
            base + b"".join(f"bad|extra-{i}|\n".encode() for i in range(223)),
        ):
            with self.assertRaises(wire.WireError):
                wire._vectors(data)
        # Exactly 256 rows and the single hard-limit-plus-one negative are legal.
        self.assertIsNone(wire._vectors(base + b"".join(
        f"bad|extra-{i}|\n".encode() for i in range(217))))
        self.assertIsNone(wire._vectors(base + b"bad|one-over|" + b"00" * 65_537 + b"\n"))
        with self.assertRaises(wire.WireError):
            wire._vectors(base + b"bad|one-over|" + b"00" * 65_537 + b"\n"
                          + b"bad|two-over|" + b"00" * 65_537 + b"\n")
        for argv in (["--roo", "private-value"], ["--unexpected", "private-value"], ["--root"]):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(wire.main(argv), 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "secure-client-wire: invalid\n")

    def test_vector_physical_line_budget_prevents_blank_comment_amplification(self) -> None:
        base = vector_bytes()
        remaining = wire.MAX_VECTOR_LINES - base.count(b"\n")
        self.assertIsNone(wire._vectors(base + b"\n" * remaining))
        self.assertIsNone(wire._vectors(base + b"#" * wire.MAX_VECTOR_LINE_BYTES))
        for tail in (b"\n" * (remaining + 1), b"#\n" * (remaining + 1),
                     b"\n" * 1_000_000, b"\r\n", b"\v", b"\f", b"\xff"):
            with self.assertRaises(wire.WireError):
                wire._vectors(base + tail)

    def test_cli_resolve_and_reader_failures_have_fixed_redacted_output(self) -> None:
        for target in ("resolve", "reader"):
            patch = (mock.patch.object(wire.Path, "resolve", side_effect=RuntimeError("private-resolve-value"))
                     if target == "resolve" else
                     mock.patch.object(wire, "_read_regular", side_effect=OSError("private-reader-value")))
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch, contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(wire.main([]), 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "secure-client-wire: invalid\n")

    def test_governance_crate_is_no_std_closed_by_default_and_dependency_free(self) -> None:
        crate = ROOT / "crates" / "secure-client-contract"
        manifest = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("dependencies", {}), {})
        self.assertEqual(manifest["features"], {
            "default": [], "command-contract-evidence": [],
            "response-contract-evidence": ["command-contract-evidence"],
            "renderer-startup-evidence": ["response-contract-evidence"],
            "display-bootstrap-v2-evidence": [],
        })
        source = (crate / "src" / "lib.rs").read_text(encoding="utf-8")
        self.assertIn("#![no_std]", source)
        self.assertIn("#![forbid(unsafe_code)]", source)
        self.assertIn("pub const SECURE_CLIENT_RUNTIME_ENABLED: bool = false;", source)
        self.assertIn('#[cfg(feature = "command-contract-evidence")]\npub mod command;', source)
        self.assertIn('#[cfg(feature = "command-contract-evidence")]\nmod codec;', source)
        self.assertIn('#[cfg(feature = "renderer-startup-evidence")]\npub use response_codec::renderer_startup;', source)
        response_codec = (crate / "src" / "response_codec.rs").read_text(encoding="utf-8")
        self.assertIn('#[cfg(feature = "renderer-startup-evidence")]\n#[path = "renderer_startup.rs"]\npub mod renderer_startup;', response_codec)

    def test_catalogue_preserves_every_runtime_command_as_unavailable(self) -> None:
        catalogue = json.loads(
            (ROOT / "docs" / "secure-client-command-catalogue.v1.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(catalogue["status"], "candidate")
        self.assertIs(catalogue["runtime_exposed"], False)
        self.assertEqual(catalogue["wire_protocol"], "command-codec-evidence-v1")
        self.assertEqual(len(catalogue["commands"]), 37)
        self.assertTrue(all(command["available"] is False for command in catalogue["commands"]))


if __name__ == "__main__":
    unittest.main()
