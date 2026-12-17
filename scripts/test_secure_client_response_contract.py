from __future__ import annotations

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import traceback
import unittest
from unittest import mock

from scripts import validate_secure_client_response_contract as contract


ROOT = Path(__file__).resolve().parent.parent
CATALOGUE = ROOT / "docs" / "secure-client-response-catalogue.v1.json"
COMMAND_CATALOGUE = ROOT / "docs" / "secure-client-command-catalogue.v1.json"
WIRE_REGISTRY = ROOT / "docs" / "schemas" / "secure-client-v1" / "registry.v1.json"
COMMAND_SOURCE = ROOT / "crates" / "secure-client-contract" / "src" / "command.rs"


class SecureClientResponseContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.good_bytes = CATALOGUE.read_bytes()
        cls.good = json.loads(cls.good_bytes)

    def setUp(self) -> None:
        for target in ("socket.socket", "socket.create_connection",
                       "subprocess.Popen", "subprocess.run"):
            patcher = mock.patch(target, side_effect=AssertionError("offline response tests"))
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def encoded(value: object) -> bytes:
        return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()

    def assert_invalid(self, data: bytes) -> None:
        with self.assertRaisesRegex(
            contract.ContractError, r"^secure-client-response-contract-invalid$"
        ):
            contract.validate_bytes(data)

    def test_checked_in_catalogue_and_reordered_equivalent_are_accepted(self) -> None:
        self.assertIsNone(contract.validate_bytes(self.good_bytes))
        self.assertIsNone(contract.validate_file(CATALOGUE))
        equivalent = json.dumps(self.good, sort_keys=True).encode("ascii")
        equivalent = equivalent.replace(b'"schema"', b'"sch\\u0065ma"', 1)
        self.assertIsNone(contract.validate_bytes(equivalent))

    def test_every_top_level_field_is_required_exact_and_typed(self) -> None:
        for key in contract.FIXED:
            with self.subTest(key=key, change="missing"):
                changed = copy.deepcopy(self.good)
                del changed[key]
                self.assert_invalid(self.encoded(changed))
            with self.subTest(key=key, change="value"):
                changed = copy.deepcopy(self.good)
                value = changed[key]
                changed[key] = (not value if type(value) is bool else
                                value + 1 if type(value) is int else
                                "changed" if type(value) is str else [])
                self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["extra"] = False
        self.assert_invalid(self.encoded(changed))

    def test_every_limit_is_required_exact_integer_and_no_extra(self) -> None:
        for key, expected in contract.LIMITS.items():
            for replacement in (expected + 1, True, str(expected), None):
                with self.subTest(key=key, replacement=replacement):
                    changed = copy.deepcopy(self.good)
                    changed["limits"][key] = replacement
                    self.assert_invalid(self.encoded(changed))
            changed = copy.deepcopy(self.good)
            del changed["limits"][key]
            self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["limits"]["extra"] = 1
        self.assert_invalid(self.encoded(changed))

    def test_all_closed_vocabulary_lists_are_exact_ordered_and_typed(self) -> None:
        names = (
            "lifecycle_states", "refusals", "effect_dispositions",
            "application_dispositions", "propagation_states", "cleanup_states",
            "delivery_states", "completion_states", "control_dispositions",
            "observation_end_reasons",
        )
        for name in names:
            with self.subTest(name=name, change="order"):
                changed = copy.deepcopy(self.good)
                changed[name][0], changed[name][1] = changed[name][1], changed[name][0]
                self.assert_invalid(self.encoded(changed))
            with self.subTest(name=name, change="missing"):
                changed = copy.deepcopy(self.good)
                changed[name].pop()
                self.assert_invalid(self.encoded(changed))
            with self.subTest(name=name, change="duplicate"):
                changed = copy.deepcopy(self.good)
                changed[name].append(changed[name][0])
                self.assert_invalid(self.encoded(changed))
            with self.subTest(name=name, change="type"):
                changed = copy.deepcopy(self.good)
                changed[name][0] = False
                self.assert_invalid(self.encoded(changed))

    def _exercise_rows(self, name: str) -> None:
        for row_index, row in enumerate(self.good[name]):
            for key, value in row.items():
                if type(value) is str:
                    same_type = value + "-changed"
                elif type(value) is bool:
                    same_type = not value
                elif type(value) is int:
                    same_type = value + 1
                elif type(value) is list:
                    same_type = [*value, "changed"]
                else:
                    self.fail(f"unexpected fixture type in {name}")
                replacements = [same_type, None, {}, 0 if type(value) is not int else True]
                for replacement in replacements:
                    with self.subTest(section=name, row=row_index, key=key,
                                      replacement=type(replacement).__name__):
                        changed = copy.deepcopy(self.good)
                        changed[name][row_index][key] = replacement
                        self.assert_invalid(self.encoded(changed))
                with self.subTest(section=name, row=row_index, key=key, change="missing"):
                    changed = copy.deepcopy(self.good)
                    del changed[name][row_index][key]
                    self.assert_invalid(self.encoded(changed))
            with self.subTest(section=name, row=row_index, change="extra"):
                changed = copy.deepcopy(self.good)
                changed[name][row_index]["extra"] = False
                self.assert_invalid(self.encoded(changed))

    def test_every_control_record_view_resource_enumeration_and_command_field(self) -> None:
        for name in ("controls", "records", "views", "resource_kinds",
                     "proposed_enumerations", "commands"):
            self._exercise_rows(name)

    def test_row_lists_reject_reordering_missing_and_duplicate_rows(self) -> None:
        for name in ("controls", "records", "views", "resource_kinds",
                     "proposed_enumerations", "commands"):
            changed = copy.deepcopy(self.good)
            changed[name][0], changed[name][1] = changed[name][1], changed[name][0]
            self.assert_invalid(self.encoded(changed))
            changed = copy.deepcopy(self.good)
            changed[name].pop()
            self.assert_invalid(self.encoded(changed))
            changed = copy.deepcopy(self.good)
            changed[name].append(copy.deepcopy(changed[name][0]))
            self.assert_invalid(self.encoded(changed))

    def test_nested_field_arrays_are_exact_and_ordered(self) -> None:
        for section in ("controls", "records", "views"):
            key = "input" if section == "controls" else "fields"
            row_index = next(index for index, row in enumerate(self.good[section])
                             if len(row[key]) > 1)
            for operation in ("swap", "remove", "duplicate"):
                changed = copy.deepcopy(self.good)
                values = changed[section][row_index][key]
                if operation == "swap":
                    values[0], values[1] = values[1], values[0]
                elif operation == "remove":
                    values.pop()
                else:
                    values.append(values[0])
                with self.subTest(section=section, operation=operation):
                    self.assert_invalid(self.encoded(changed))

    def test_every_invariant_name_and_boolean_is_exact(self) -> None:
        for key, expected in contract.INVARIANTS.items():
            self.assertIs(type(expected), bool)
            changed = copy.deepcopy(self.good)
            changed["invariants"][key] = not expected
            self.assert_invalid(self.encoded(changed))
            changed = copy.deepcopy(self.good)
            changed["invariants"][key] = int(expected)
            self.assert_invalid(self.encoded(changed))
            changed = copy.deepcopy(self.good)
            del changed["invariants"][key]
            self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["invariants"]["extra"] = True
        self.assert_invalid(self.encoded(changed))

    def test_record_payload_and_logging_flags_are_closed(self) -> None:
        self.assertTrue(next(row for row in self.good["records"]
                             if row["name"] == "ViewDelivery")["contains_user_payload"])
        self.assertTrue(all(row["loggable"] is False for row in self.good["records"]))
        self.assertEqual(sum(row["contains_user_payload"] for row in self.good["records"]), 1)
        for index in range(len(self.good["records"])):
            for key in ("contains_user_payload", "loggable"):
                changed = copy.deepcopy(self.good)
                changed["records"][index][key] = not changed["records"][index][key]
                self.assert_invalid(self.encoded(changed))

    def test_duplicate_keys_at_all_object_levels_are_rejected(self) -> None:
        text = self.good_bytes.decode()
        cases = (
            text.replace('"schema":', '"schema":"x","schema":', 1),
            text.replace('"max_attachments":', '"max_attachments":1,"max_attachments":', 1),
            text.replace('"name":', '"name":"x","name":', 1),
            text.replace('"no_native_rust_object_serialization":',
                         '"no_native_rust_object_serialization":false,"no_native_rust_object_serialization":', 1),
            text.replace('"status":', '"st\\u0061tus":"x","status":', 1),
        )
        for malformed in cases:
            self.assert_invalid(malformed.encode())

    def test_decoder_boundaries_types_numbers_encoding_and_depth(self) -> None:
        cases = (
            b"\xef\xbb\xbf" + self.good_bytes, b"\xff", b"null", b"[]", b"{} trailing",
            b'{"x":1.0}', b'{"x":-1}', b'{"x":01}', b'{"x":4194305}',
            b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}',
            b'{"x":"\\ud800"}', b'{"x":"unterminated}', b"]", b"\x00",
        )
        for data in cases:
            self.assert_invalid(data)
        with mock.patch.object(json, "loads", side_effect=RecursionError):
            self.assert_invalid(self.good_bytes)
        too_deep = b"[" * 9 + b"0" + b"]" * 9
        with mock.patch.object(json, "loads", side_effect=AssertionError("decoder called")):
            self.assert_invalid(too_deep)
        self.assertIsNone(contract._prescan(b"[" * 8 + b"0" + b"]" * 8))
        quoted = json.dumps({"x": "\\\"" + "[{" * 20}).encode()
        self.assertIsNone(contract._prescan(quoted))

    def test_integer_lexemes_are_bounded_before_conversion(self) -> None:
        for lexeme in ("00", "-0", "-1", "+1", "1.0", "1e0", "4194305", "9" * 20_000):
            with self.assertRaises(contract.ContractError):
                contract._integer(lexeme)
        self.assertEqual(contract._integer("0"), 0)
        self.assertEqual(contract._integer("4194304"), 4_194_304)

    def test_string_limit_surrogates_and_exact_byte_limit(self) -> None:
        changed = copy.deepcopy(self.good)
        changed["schema"] = "x" * 257
        self.assert_invalid(self.encoded(changed))
        self.assert_invalid(b'{"x":"\\udfff"}')
        padding = contract.MAX_BYTES - len(self.good_bytes)
        self.assertGreater(padding, 0)
        self.assertIsNone(contract.validate_bytes(self.good_bytes + b" " * padding))
        self.assert_invalid(self.good_bytes + b" " * (padding + 1))
        with self.assertRaises(contract.ContractError):
            contract.validate_bytes(bytearray(self.good_bytes))  # type: ignore[arg-type]

    def test_scalar_guards_are_exercised_independently_of_expected_field_values(self) -> None:
        self.assertIsNone(contract._check_strings("x" * 256))
        for value in ("x" * 257, "\ud800", {"\udfff": "value"}, ["x" * 257]):
            with self.assertRaises(contract.ContractError):
                contract._check_strings(value)
        with mock.patch.object(contract.json, "loads") as loads:
            self.assert_invalid(self.good_bytes + b" " * contract.MAX_BYTES)
            loads.assert_not_called()
        self.assertIsNone(contract._prescan(b'{"x":"escaped \\\" [[{{ ]]}]"}'))

    def test_non_bytes_and_subclasses_refuse_before_user_methods_or_json(self) -> None:
        class NotPlainBytes(bytes):
            def decode(self, *_args, **_kwargs):
                raise AssertionError("subclass decode must not run")
        for data in (None, "{}", bytearray(self.good_bytes), memoryview(self.good_bytes), NotPlainBytes(self.good_bytes)):
            with mock.patch.object(contract.json, "loads") as loads:
                with self.assertRaises(contract.ContractError):
                    contract.validate_bytes(data)
                loads.assert_not_called()

    def test_parser_error_chaining_is_suppressed(self) -> None:
        secret = "private-parser-marker"
        with mock.patch.object(contract.json, "loads", side_effect=ValueError(secret)):
            try:
                contract.validate_bytes(self.good_bytes)
            except contract.ContractError as error:
                self.assertTrue(error.__suppress_context__)
                self.assertNotIn(secret, "".join(traceback.format_exception(error)))
            else:
                self.fail("parser failure accepted")

    def test_checked_in_command_order_and_reference_kinds_remain_compatible(self) -> None:
        old = json.loads(COMMAND_CATALOGUE.read_bytes())
        registry = json.loads(WIRE_REGISTRY.read_bytes())
        self.assertEqual([row["name"] for row in old["commands"]],
                         [row["name"] for row in self.good["commands"]])
        for request, response in zip(old["commands"], self.good["commands"], strict=True):
            self.assertEqual(request["view"], response["view"])
            self.assertEqual(request["effect"] in ("persistent", "reconcile"),
                             response["effect"] == "persistent")
        for name in old["limits"].keys() & self.good["limits"].keys():
            self.assertEqual(old["limits"][name], self.good["limits"][name])
        response_commands = [(row["request_opcode"], row["name"])
                             for row in self.good["commands"]]
        self.assertEqual(response_commands,
                         [(row["id"], row["name"]) for row in registry["commands"]])
        self.assertEqual([opcode for opcode, _name in response_commands], list(range(1, 38)))
        expected = [(row["name"], row["kind"]) for row in self.good["resource_kinds"]]
        source = COMMAND_SOURCE.read_text(encoding="utf-8")
        for name, kind in expected:
            self.assertIn(f"{name} = {kind},", source)

    def test_experimental_allocation_does_not_promote_runtime_or_commands(self) -> None:
        self.assertEqual(self.good["allocation_scope"], "experimental-syntax-only")
        for name in ("response_wire_allocation_enabled", "control_wire_allocation_enabled"):
            self.assertIs(self.good[name], True)
        for name in ("runtime_exposed", "native_join_implemented",
                     "resource_owner_implemented", "independent_security_review_complete"):
            self.assertIs(self.good[name], False)
        for section in ("commands", "controls", "proposed_enumerations"):
            self.assertTrue(all(row["available"] is False for row in self.good[section]))
        self.assertEqual(len(self.good["views"]), 32)
        self.assertEqual([row["name"] for row in self.good["views"][23:25]],
                         ["lifecycle-observation", "delivery-observation"])

    def test_validate_file_rejects_missing_directory_symlink_fifo_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "private-directory"
            directory.mkdir()
            target = root / "target"
            target.write_bytes(self.good_bytes)
            link = root / "private-link"
            link.symlink_to(target)
            oversized = root / "oversized"
            oversized.write_bytes(b" " * (contract.MAX_BYTES + 1))
            paths = [root / "missing-private", directory, link, oversized]
            if hasattr(os, "mkfifo"):
                fifo = root / "private-fifo"
                os.mkfifo(fifo, 0o600)
                paths.append(fifo)
            for path in paths:
                with mock.patch.object(contract.os, "open") as opened:
                    with self.assertRaises(contract.ContractError):
                        contract.validate_file(path)
                    opened.assert_not_called()

    def test_exact_file_byte_bound_and_open_stat_failures_are_redacted_and_closed(self) -> None:
        real_close = os.close
        real_stat = os.fstat
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixture.json"
            path.write_bytes(self.good_bytes + b" " * (contract.MAX_BYTES - len(self.good_bytes)))
            self.assertIsNone(contract.validate_file(path))
            for function, failing_call in (("open", 1), ("fstat", 1), ("fstat", 2)):
                calls = 0
                def fail_at_call(*args):
                    nonlocal calls
                    calls += 1
                    if calls == failing_call:
                        raise OSError("private-backend-marker")
                    return real_stat(*args)
                with mock.patch.object(contract.os, function, side_effect=fail_at_call), mock.patch.object(contract.os, "close", wraps=real_close) as close:
                    with self.assertRaises(contract.ContractError) as caught:
                        contract.validate_file(path)
                    self.assertTrue(caught.exception.__suppress_context__)
                    self.assertIsNone(caught.exception.__cause__)
                    self.assertNotIn("private-backend-marker", "".join(traceback.format_exception(caught.exception)))
                    self.assertEqual(close.call_count, 0 if function == "open" else 1)

    def test_each_nested_field_descriptor_is_checked_not_only_array_length(self) -> None:
        for section in ("controls", "records", "views"):
            key = "input" if section == "controls" else "fields"
            for row_index, row in enumerate(self.good[section]):
                for index in range(len(row[key])):
                    changed = copy.deepcopy(self.good)
                    changed[section][row_index][key][index] += "-changed"
                    self.assert_invalid(self.encoded(changed))

    def test_file_reader_short_reads_exact_eof_and_growth(self) -> None:
        real_read = os.read

        def short_read(fd: int, count: int) -> bytes:
            self.assertLessEqual(count, 8192)
            return real_read(fd, min(count, 7))

        with mock.patch.object(contract.os, "read", side_effect=short_read):
            self.assertIsNone(contract.validate_file(CATALOGUE))
        with mock.patch.object(contract.os, "read", return_value=b""):
            with self.assertRaises(contract.ContractError):
                contract.validate_file(CATALOGUE)

        consumed = 0
        def growing_read(_fd: int, count: int) -> bytes:
            nonlocal consumed
            consumed += count
            return b" " * count
        with mock.patch.object(contract.os, "read", side_effect=growing_read):
            with self.assertRaises(contract.ContractError):
                contract.validate_file(CATALOGUE)
        self.assertEqual(consumed, contract.MAX_BYTES + 1)

    def test_file_reader_refuses_identity_and_metadata_changes_before_or_after_read(self) -> None:
        real_fstat = os.fstat
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
        for field in fields:
            for call in (1, 2):
                if call == 1 and field not in ("st_dev", "st_ino", "st_mode"):
                    continue
                calls = 0
                def changed_fstat(fd: int):
                    nonlocal calls
                    calls += 1
                    original = real_fstat(fd)
                    values = {name: getattr(original, name) for name in fields}
                    if calls == call:
                        values[field] = (stat.S_IFIFO | 0o600 if field == "st_mode"
                                         else values[field] + 1)
                    return type("Stat", (), values)()
                with self.subTest(field=field, call=call):
                    with mock.patch.object(contract.os, "fstat", side_effect=changed_fstat):
                        with mock.patch.object(contract.os, "read", wraps=os.read) as read:
                            with self.assertRaises(contract.ContractError):
                                contract.validate_file(CATALOGUE)
                            if call == 1:
                                read.assert_not_called()

    def test_file_reader_closes_on_validation_read_and_close_failures(self) -> None:
        real_close = os.close
        with tempfile.TemporaryDirectory() as temporary:
            invalid = Path(temporary) / "invalid.json"
            invalid.write_bytes(b"not-json")
            with mock.patch.object(contract.os, "close", wraps=real_close) as close:
                with self.assertRaises(contract.ContractError):
                    contract.validate_file(invalid)
                close.assert_called_once()
        with mock.patch.object(contract.os, "close", wraps=real_close) as close:
            with mock.patch.object(contract.os, "read", side_effect=OSError("private")):
                with self.assertRaises(contract.ContractError):
                    contract.validate_file(CATALOGUE)
            close.assert_called_once()
        def close_then_fail(fd: int) -> None:
            real_close(fd)
            raise OSError("private")
        with mock.patch.object(contract.os, "close", side_effect=close_then_fail):
            with self.assertRaises(contract.ContractError):
                contract.validate_file(CATALOGUE)

    def test_actual_open_uses_exact_read_only_posix_guard_flags(self) -> None:
        real_open = os.open
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        with mock.patch.object(contract.os, "open", wraps=real_open) as opened:
            self.assertIsNone(contract.validate_file(CATALOGUE))
        opened.assert_called_once_with(CATALOGUE, flags)

    def test_missing_posix_flag_refuses_before_open(self) -> None:
        original = os.O_NOFOLLOW
        try:
            del os.O_NOFOLLOW
            with mock.patch.object(contract.os, "open", side_effect=AssertionError("opened")):
                with self.assertRaises(contract.ContractError):
                    contract.validate_file(CATALOGUE)
        finally:
            os.O_NOFOLLOW = original

    def test_cli_success_failure_help_and_default_path_failure_are_closed(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(contract.main([str(CATALOGUE)]), 0)
        self.assertEqual(stdout.getvalue(),
                         "secure-client-response-contract: candidate valid; runtime unavailable\n")
        self.assertEqual(stderr.getvalue(), "")
        malicious = "/missing/private-token-DO-NOT-PRINT\nsecond"
        for argv in ([malicious], [str(CATALOGUE), malicious], ["--unknown"], ["--he"]):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(contract.main(argv), 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "secure-client-response-contract: invalid\n")
        with mock.patch.object(Path, "resolve", side_effect=OSError("private")):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(contract.main([]), 1)
            self.assertEqual(stderr.getvalue(), "secure-client-response-contract: invalid\n")
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                contract.main(["--help"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("usage:", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
