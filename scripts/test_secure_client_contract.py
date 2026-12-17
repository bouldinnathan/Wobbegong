from __future__ import annotations

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import traceback
import unittest
from unittest import mock

from scripts import validate_secure_client_contract as contract


CATALOGUE = (
    Path(__file__).resolve().parent.parent
    / "docs"
    / "secure-client-command-catalogue.v1.json"
)


class SecureClientContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.good_bytes = CATALOGUE.read_bytes()
        cls.good = json.loads(cls.good_bytes)

    def setUp(self) -> None:
        for target in ("socket.socket", "socket.create_connection",
                       "subprocess.Popen", "subprocess.run"):
            patcher = mock.patch(target, side_effect=AssertionError("offline catalogue tests"))
            patcher.start()
            self.addCleanup(patcher.stop)

    def encoded(self, value: object) -> bytes:
        return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()

    def assert_invalid(self, data: bytes) -> None:
        with self.assertRaisesRegex(
            contract.ContractError, r"^secure-client-contract-invalid$"
        ):
            contract.validate_bytes(data)

    def test_checked_in_catalogue_is_exactly_accepted(self) -> None:
        self.assertIsNone(contract.validate_bytes(self.good_bytes))
        self.assertIsNone(contract.validate_file(CATALOGUE))

    def test_command_codec_evidence_is_not_a_runtime_or_response_promotion(self) -> None:
        self.assertEqual(self.good["wire_protocol"], "command-codec-evidence-v1")
        self.assertIs(self.good["runtime_exposed"], False)
        self.assertEqual(self.good["encrypted_ipc"], "unimplemented")
        self.assertEqual(self.good["fresh_user_authentication"], "unimplemented")
        self.assertTrue(all(command["available"] is False for command in self.good["commands"]))
        for stale in ("unallocated", "secure-client-v1", "production"):
            changed = copy.deepcopy(self.good)
            changed["wire_protocol"] = stale
            self.assert_invalid(self.encoded(changed))

    def test_every_top_level_field_is_fixed_and_required(self) -> None:
        replacements = {
            "schema": "changed",
            "status": "available",
            "runtime_exposed": True,
            "wire_protocol": "allocated",
            "encrypted_ipc": "implemented",
            "trusted_profile_registry": "implemented",
            "fresh_user_authentication": "implemented",
            "limits": {},
            "commands": [],
        }
        for key in contract.TOP_KEYS:
            with self.subTest(key=key, change="value"):
                changed = copy.deepcopy(self.good)
                changed[key] = replacements[key]
                self.assert_invalid(self.encoded(changed))
            with self.subTest(key=key, change="missing"):
                changed = copy.deepcopy(self.good)
                del changed[key]
                self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["extra"] = "field"
        self.assert_invalid(self.encoded(changed))

    def test_every_limit_name_value_and_integer_type_is_exact(self) -> None:
        for key, expected in contract.LIMITS.items():
            with self.subTest(key=key, change="value"):
                changed = copy.deepcopy(self.good)
                changed["limits"][key] = expected + 1
                self.assert_invalid(self.encoded(changed))
            with self.subTest(key=key, change="boolean"):
                changed = copy.deepcopy(self.good)
                changed["limits"][key] = True
                self.assert_invalid(self.encoded(changed))
            with self.subTest(key=key, change="missing"):
                changed = copy.deepcopy(self.good)
                del changed["limits"][key]
                self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["limits"]["extra"] = 1
        self.assert_invalid(self.encoded(changed))

    def test_every_command_row_and_field_value_is_exact(self) -> None:
        for row_index in range(33):
            for key in contract.COMMAND_KEYS:
                for replacement in ("changed", True, None, 0, [], {}):
                    with self.subTest(row=row_index, key=key, replacement=replacement):
                        changed = copy.deepcopy(self.good)
                        changed["commands"][row_index][key] = replacement
                        self.assert_invalid(self.encoded(changed))

    def test_every_command_field_is_required_and_no_extra_is_allowed(self) -> None:
        for row_index in range(33):
            for key in contract.COMMAND_KEYS:
                with self.subTest(row=row_index, key=key, change="missing"):
                    changed = copy.deepcopy(self.good)
                    del changed["commands"][row_index][key]
                    self.assert_invalid(self.encoded(changed))
            with self.subTest(row=row_index, change="addition"):
                changed = copy.deepcopy(self.good)
                changed["commands"][row_index]["extra"] = "field"
                self.assert_invalid(self.encoded(changed))

    def test_command_order_missing_and_duplicate_rows_are_rejected(self) -> None:
        changed = copy.deepcopy(self.good)
        changed["commands"][0], changed["commands"][1] = (
            changed["commands"][1],
            changed["commands"][0],
        )
        self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["commands"].pop(12)
        self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["commands"].append(copy.deepcopy(changed["commands"][0]))
        self.assert_invalid(self.encoded(changed))

    def test_duplicate_keys_at_every_object_level_are_rejected(self) -> None:
        text = self.good_bytes.decode()
        cases = (
            text.replace('"schema":', '"schema":"x","schema":', 1),
            text.replace(
                '"max_attachments":',
                '"max_attachments":1,"max_attachments":',
                1,
            ),
            text.replace('"name":', '"name":"x","name":', 1),
        )
        for index, malformed in enumerate(cases):
            with self.subTest(level=index):
                self.assert_invalid(malformed.encode())

    def test_invalid_encoding_numbers_types_and_trailing_input_are_rejected(self) -> None:
        cases = (
            b"\xef\xbb\xbf" + self.good_bytes,
            b"\xff",
            b"null",
            b"[]",
            b"{} trailing",
            b'{"value":1.0}',
            b'{"value":-1}',
            b'{"value":01}',
            b'{"value":4194305}',
            b'{"value":NaN}',
            b'{"value":Infinity}',
            b'{"value":-Infinity}',
            b'{"value":"\\x00"}',
            b'{"value":"\\u0080"}',
            '{"value":"é"}'.encode(),
        )
        for data in cases:
            with self.subTest(data=data[:24]):
                self.assert_invalid(data)

        changed = copy.deepcopy(self.good)
        changed["runtime_exposed"] = 0
        self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["commands"][0]["available"] = 0
        self.assert_invalid(self.encoded(changed))

    def test_decoder_recursion_failure_is_closed(self) -> None:
        with mock.patch.object(json, "loads", side_effect=RecursionError):
            self.assert_invalid(self.good_bytes)

    def test_non_ascii_and_long_strings_are_rejected_anywhere(self) -> None:
        changed = copy.deepcopy(self.good)
        changed["schema"] = "a" * 65
        self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["commands"][0]["name"] = "caf\u00e9"
        self.assert_invalid(self.encoded(changed))
        changed = copy.deepcopy(self.good)
        changed["limits"]["\u00e9"] = changed["limits"].pop("max_profiles")
        self.assert_invalid(self.encoded(changed))

    def test_prescan_rejects_excess_depth_before_json_decoder(self) -> None:
        too_deep = b"[" * 9 + b"0" + b"]" * 9
        with mock.patch.object(json, "loads", side_effect=AssertionError("decoder called")):
            self.assert_invalid(too_deep)
        self.assert_invalid(b"]")

    def test_exact_size_and_semantically_equal_source_json_are_accepted(self) -> None:
        padding = contract.MAX_BYTES - len(self.good_bytes)
        self.assertGreater(padding, 0)
        self.assertIsNone(contract.validate_bytes(self.good_bytes + b" " * padding))
        self.assert_invalid(self.good_bytes + b" " * (padding + 1))
        # This is documentary JSON, not a canonical cryptographic wire format.
        equivalent = json.dumps(self.good, sort_keys=True).encode("ascii")
        equivalent = equivalent.replace(b'"schema"', b'"sch\\u0065ma"', 1)
        self.assertIsNone(contract.validate_bytes(equivalent))

    def test_prescan_tracks_escaped_quotes_and_actual_depth(self) -> None:
        self.assertIsNone(contract._prescan(b"[" * 8 + b"0" + b"]" * 8))
        literal = json.dumps({'quoted': '\\"' + "{[" * 20}).encode("ascii")
        self.assertIsNone(contract._prescan(literal))
        for suffix in (b"}", b'"unterminated', b"[]", b"\x00"):
            self.assert_invalid(self.good_bytes + suffix)
        for marker in (b"\xc0\xaf", b"\xed\xa0\x80", b"\xff", b"\\ud800"):
            self.assert_invalid(self.good_bytes.replace(b"candidate", marker, 1))

    def test_duplicate_escaped_equal_keys_do_not_normalize_into_acceptance(self) -> None:
        duplicate = self.good_bytes.replace(
            b'"status": "candidate",',
            b'"status": "candidate", "st\\u0061tus": "candidate",', 1,
        )
        self.assertNotEqual(duplicate, self.good_bytes)
        self.assert_invalid(duplicate)

    def test_lexical_numbers_are_checked_before_large_integer_conversion(self) -> None:
        for lexeme in ("00", "-0", "-1", "+1", "1.0", "1e0", "4194305", "9" * 20000):
            with self.subTest(length=len(lexeme)):
                with self.assertRaises(contract.ContractError):
                    contract._integer(lexeme)
        self.assertEqual(contract._integer("4194304"), 4194304)
        self.assertEqual(contract._integer("0"), 0)
        for replacement in (0, None, [], {}, "false"):
            changed = copy.deepcopy(self.good)
            changed["runtime_exposed"] = replacement
            self.assert_invalid(self.encoded(changed))

    def test_parser_error_chaining_does_not_print_backend_details(self) -> None:
        secret_marker = "private-parser-marker-not-for-diagnostics"
        with mock.patch.object(contract.json, "loads", side_effect=ValueError(secret_marker)):
            try:
                contract.validate_bytes(self.good_bytes)
            except contract.ContractError as error:
                self.assertTrue(error.__suppress_context__)
                self.assertNotIn(secret_marker, "".join(traceback.format_exception(error)))
            else:
                self.fail("parser error was accepted")

    def test_wrong_input_object_and_oversize_are_redacted(self) -> None:
        self.assert_invalid(b" " * (contract.MAX_BYTES + 1))
        with self.assertRaisesRegex(
            contract.ContractError, r"^secure-client-contract-invalid$"
        ):
            contract.validate_bytes(bytearray(self.good_bytes))  # type: ignore[arg-type]

    def test_validate_file_rejects_missing_directory_symlink_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            missing = root / "missing-secret-name"
            directory = root / "directory-secret-name"
            directory.mkdir()
            target = root / "target"
            target.write_bytes(self.good_bytes)
            link = root / "link-secret-name"
            link.symlink_to(target)
            oversized = root / "oversized"
            oversized.write_bytes(b" " * (contract.MAX_BYTES + 1))
            for path in (missing, directory, link, oversized):
                with self.subTest(kind=path.name):
                    with self.assertRaisesRegex(
                        contract.ContractError,
                        r"^secure-client-contract-invalid$",
                    ):
                        contract.validate_file(path)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO unsupported")
    def test_validate_file_rejects_fifo_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fifo = Path(temporary) / "candidate.fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(contract.ContractError):
                contract.validate_file(fifo)

    def test_validate_file_closes_descriptor_after_validation_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "candidate.json"
            path.write_bytes(b"not json")
            real_close = os.close
            closed: list[int] = []

            def observed_close(fd: int) -> None:
                closed.append(fd)
                real_close(fd)

            with mock.patch.object(contract.os, "close", side_effect=observed_close):
                with self.assertRaises(contract.ContractError):
                    contract.validate_file(path)
            self.assertEqual(len(closed), 1)

    def test_file_reader_handles_short_reads_and_requires_exact_eof(self) -> None:
        real_read = os.read

        def short_read(fd: int, count: int) -> bytes:
            self.assertLessEqual(count, 8192)
            return real_read(fd, min(count, 7))

        with mock.patch.object(contract.os, "read", side_effect=short_read):
            self.assertIsNone(contract.validate_file(CATALOGUE))
        with mock.patch.object(contract.os, "read", return_value=b""):
            with self.assertRaises(contract.ContractError):
                contract.validate_file(CATALOGUE)

    def test_file_reader_refuses_growth_even_when_initial_size_is_bounded(self) -> None:
        consumed = 0

        def growing_read(_fd: int, count: int) -> bytes:
            nonlocal consumed
            consumed += count
            return b" " * count

        with mock.patch.object(contract.os, "read", side_effect=growing_read):
            with self.assertRaises(contract.ContractError):
                contract.validate_file(CATALOGUE)
        self.assertEqual(consumed, contract.MAX_BYTES + 1)

    def test_file_reader_refuses_substitution_and_changed_metadata(self) -> None:
        real_fstat = os.fstat
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
        for field in fields:
            for changed_call in (1, 2):
                if changed_call == 1 and field not in ("st_dev", "st_ino", "st_mode"):
                    continue
                calls = 0

                def altered_fstat(fd: int):
                    nonlocal calls
                    calls += 1
                    original = real_fstat(fd)
                    values = {name: getattr(original, name) for name in fields}
                    if calls == changed_call:
                        values[field] = (stat.S_IFIFO | 0o600 if field == "st_mode"
                                         else values[field] + 1)
                    return SimpleNamespace(**values)

                with self.subTest(field=field, changed_call=changed_call):
                    with mock.patch.object(contract.os, "fstat", side_effect=altered_fstat):
                        with mock.patch.object(contract.os, "read", wraps=os.read) as read:
                            with self.assertRaises(contract.ContractError):
                                contract.validate_file(CATALOGUE)
                            if changed_call == 1:
                                # The final fstat mismatch must not mask failure
                                # to refuse a substituted object before reading.
                                read.assert_not_called()

    def test_file_reader_closes_on_read_error_and_refuses_close_error(self) -> None:
        real_close = os.close
        with mock.patch.object(contract.os, "close", wraps=real_close) as close:
            with mock.patch.object(contract.os, "read", side_effect=OSError("private-I/O-marker")):
                with self.assertRaisesRegex(contract.ContractError, "^secure-client-contract-invalid$"):
                    contract.validate_file(CATALOGUE)
            close.assert_called_once()

        def close_then_error(fd: int) -> None:
            real_close(fd)
            raise OSError("private-close-marker")

        with mock.patch.object(contract.os, "close", side_effect=close_then_error):
            with self.assertRaisesRegex(contract.ContractError, "^secure-client-contract-invalid$"):
                contract.validate_file(CATALOGUE)

    def test_missing_no_follow_primitive_refuses_before_open(self) -> None:
        original = os.O_NOFOLLOW
        try:
            del os.O_NOFOLLOW
            with mock.patch.object(contract.os, "open", side_effect=AssertionError("opened")):
                with self.assertRaises(contract.ContractError):
                    contract.validate_file(CATALOGUE)
        finally:
            os.O_NOFOLLOW = original

    def test_cli_success_and_failures_have_fixed_closed_output(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = contract.main([str(CATALOGUE)])
        self.assertEqual(result, 0)
        self.assertEqual(
            stdout.getvalue(),
            "secure-client-contract: candidate valid; runtime unavailable\n",
        )
        self.assertEqual(stderr.getvalue(), "")

        malicious = "/missing/private-token-DO-NOT-PRINT\nsecond-line"
        for argv in ([malicious], [str(CATALOGUE), malicious], ["--unknown"], ["--he"]):
            with self.subTest(argv=argv):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    result = contract.main(argv)
                self.assertEqual(result, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), "secure-client-contract: invalid\n")
                self.assertNotIn("private-token", stderr.getvalue())

    def test_cli_help_remains_standard(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                contract.main(["--help"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("usage:", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
