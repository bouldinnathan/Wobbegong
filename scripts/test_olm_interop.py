"""Pure Olm-reference admission tests; ordinary discovery never loads libolm."""

from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
import ctypes as ct
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from testing.crypto_interop import olm_reference as reference
from scripts import run_olm_interop as runner
from scripts import run_path_hpke_interop as command_runner


FRAME_PREFIX = bytes.fromhex("a4001818010202")
ELF_FIXTURE = b"\x7fELF\x02\x01nonexecuted-library-fixture"
LIBRARY_LIMIT = 2 * 1024 * 1024
RUN_MARKERS = (b"wobbegong-olm-interop-v1:sender:4:3:25:13",
               b"wobbegong-olm-interop-v1:initiator:3:1:1:14")
RUN_SUMMARY = (b"test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; "
               b"0 filtered out; finished in 0.01s")
RUN_SUCCESS = b"\n".join((*RUN_MARKERS, RUN_SUMMARY)) + b"\n"


class WithoutLibrary(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(reference.ct, "CDLL", side_effect=AssertionError(
            "ordinary test must not load a native library"))
        self.loader = patcher.start()
        self.addCleanup(patcher.stop)


class FrameTests(WithoutLibrary):
    def test_registered_constants_and_literal_minimal_goldens(self):
        self.assertEqual((reference.MAX_NATIVE, reference.MAX_FRAME, reference.MAX_LINE,
                          reference.MAX_BUFFER), (65411, 65423, 140000, 131072))
        for kind, golden in ((0, "a400181801020200034155"), (1, "a400181801020201034155")):
            with self.subTest(kind=kind):
                wire = bytes.fromhex(golden)
                self.assertEqual(reference.frame(kind, b"U"), wire)
                self.assertEqual(reference.unframe(wire), (kind, b"U"))
        self.loader.assert_not_called()

    def test_shortest_length_widths_and_exact_maximum_roundtrip(self):
        for size, head in ((1, b"\x41"), (23, b"\x57"), (24, b"\x58\x18"),
                           (255, b"\x58\xff"), (256, b"\x59\x01\x00"),
                           (65411, b"\x59\xff\x83")):
            native = bytes(index % 256 for index in range(size))
            for kind in (0, 1):
                with self.subTest(size=size, kind=kind):
                    expected = FRAME_PREFIX + bytes((kind, 3)) + head + native
                    self.assertEqual(reference.frame(kind, native), expected)
                    self.assertEqual(reference.unframe(expected), (kind, native))
        self.assertEqual(len(reference.frame(1, b"x" * 65411)), 65423)

    def test_encoder_rejects_empty_over_limit_and_nonexact_kind(self):
        for kind in (-1, 2, 256, True, False, 1.0, "1", None):
            with self.subTest(kind=kind), self.assertRaises(reference.Refused):
                reference.frame(kind, b"x")
        for native in (b"", b"x" * 65412):
            with self.subTest(length=len(native)), self.assertRaises(reference.Refused):
                reference.frame(0, native)

    def test_unknown_schema_profile_kind_keys_and_legacy_format_refuse(self):
        golden = bytes.fromhex("a400181801020200034155")
        for offset in range(9):
            changed = bytearray(golden)
            changed[offset] = 2 if offset == 7 else changed[offset] ^ 1
            with self.subTest(offset=offset), self.assertRaises(reference.Refused):
                reference.unframe(bytes(changed))
        for malformed in (b"\x00\x00\x00\x00\x01U", golden + b"\x04\x00",
                          b"\xa5" + golden[1:] + b"\x04\x00"):
            with self.subTest(length=len(malformed)), self.assertRaises(reference.Refused):
                reference.unframe(malformed)

    def test_nonshortest_indefinite_wrong_major_zero_and_over_limit_refuse(self):
        prefix = FRAME_PREFIX + b"\x00\x03"
        malformed = (
            prefix + b"\x40", prefix + b"\x58\x01U", prefix + b"\x59\x00\x01U",
            prefix + b"\x59\x00\x18" + b"x" * 24,
            prefix + b"\x5a\x00\x00\x01\x00" + b"x" * 256,
            prefix + b"\x5f\x41U\xff", prefix + b"\x61U",
            prefix + b"\x59\xff\x84" + b"x" * 65412,
            prefix + b"\x59\xff\xff" + b"x" * 65535,
        )
        for index, wire in enumerate(malformed):
            with self.subTest(index=index), self.assertRaises(reference.Refused):
                reference.unframe(wire)

    def test_truncation_declared_length_mismatch_and_trailing_bytes_refuse(self):
        for size in (1, 24, 256):
            wire = reference.frame(0, b"x" * size)
            for end in range(len(wire)):
                with self.subTest(size=size, end=end), self.assertRaises(reference.Refused):
                    reference.unframe(wire[:end])
            for suffix in (b"\x00", b"\n", b"\r\n", wire):
                with self.subTest(size=size, trailing=len(suffix)), self.assertRaises(reference.Refused):
                    reference.unframe(wire + suffix)

    def test_structural_admission_preserves_opaque_bytes_without_authentication(self):
        native = bytes(range(256))
        wire = reference.frame(1, native)
        changed = wire[:-1] + bytes([wire[-1] ^ 1])
        kind, decoded = reference.unframe(changed)
        self.assertNotEqual(decoded, native)
        self.assertEqual(reference.frame(kind, decoded), changed)
        self.loader.assert_not_called()


class TextEncodingTests(WithoutLibrary):
    def test_lowercase_hex_accepts_exact_limit_and_preserves_leading_zeros(self):
        self.assertEqual(reference.unhex(b"0001aaff", 4), bytes.fromhex("0001aaff"))
        self.assertEqual(reference.unhex(b"00", 1), b"\x00")
        self.assertEqual(reference.unhex(b"00" * 32, 32), b"\x00" * 32)

    def test_hex_rejects_empty_odd_uppercase_whitespace_nonascii_and_over_limit(self):
        for value, maximum in ((b"", 32), (b"0", 32), (b"AA", 32), (b"aF", 32),
                               (b"aa bb", 32), (b"aa\n", 32), (b"aa\r", 32),
                               (b"0xaa", 32), (b"\xff\xff", 32), (b"0000", 1), (b"00", 0)):
            with self.subTest(value=value, maximum=maximum), self.assertRaises(reference.Refused):
                reference.unhex(value, maximum)

    def test_unpadded_base64_roundtrips_each_remainder_and_exact_bound(self):
        for size in (1, 2, 3, 31, 32, 33):
            raw = bytes(range(size))
            encoded = base64.b64encode(raw).rstrip(b"=")
            with self.subTest(size=size):
                self.assertEqual(reference.unbase64(encoded, size), raw)

    def test_base64_refuses_padding_unused_bits_whitespace_and_bad_alphabet(self):
        for value, maximum in ((b"", 32), (b"Zg=", 32), (b"Zg==", 32), (b"Zh", 32),
                               (b"Zm9", 32), (b"Z", 32), (b" Zg", 32), (b"Zg\n", 32),
                               (b"Zg\r", 32), (b"Zg\x00", 32), (b"__8", 32),
                               (b"\xff\xff", 32), (b"Zm9v", 2), (b"Zg", 0)):
            with self.subTest(value=value, maximum=maximum), self.assertRaises(reference.Refused):
                reference.unbase64(value, maximum)

    def test_public_payloads_have_exact_three_sizes_and_deterministic_pattern(self):
        self.assertEqual(reference.SIZES, (1, 257, 8192))
        for index, size in enumerate((1, 257, 8192)):
            value = reference.payload(index)
            self.assertEqual(len(value), size)
            self.assertEqual(value, bytes((position * 73 + index * 17) % 256 for position in range(size)))
            self.assertEqual(reference.payload(index), value)
        self.assertEqual(reference.payload(0), b"\x00")
        for index in (-1, 3, 100, True, False, 1.0, "1", None):
            with self.subTest(index=index), self.assertRaises(reference.Refused):
                reference.payload(index)


class LibraryAdmissionTests(WithoutLibrary):
    def setUp(self):
        super().setUp()
        self.temporary = tempfile.TemporaryDirectory(prefix="wobbegong-olm-admission.")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name)
        self.path = self.private / "nonexecuted-libolm-fixture.so"
        self.path.write_bytes(ELF_FIXTURE)
        self.digest = hashlib.sha256(ELF_FIXTURE).hexdigest()

    def test_regular_elf_prefix_and_exact_file_limit_are_admitted_without_loading(self):
        self.assertEqual(reference.library_bytes(self.path), ELF_FIXTURE)
        bounded = ELF_FIXTURE + b"x" * (LIBRARY_LIMIT - len(ELF_FIXTURE))
        self.path.write_bytes(bounded)
        self.assertEqual(reference.library_bytes(self.path), bounded)
        self.loader.assert_not_called()

    def test_empty_nonelf_wrong_class_endian_and_oversize_refuse(self):
        for value in (b"", b"not-ELF", b"\x7fELF\x01\x01fixture", b"\x7fELF\x02\x02fixture",
                      ELF_FIXTURE + b"x" * (LIBRARY_LIMIT + 1 - len(ELF_FIXTURE))):
            self.path.write_bytes(value)
            with self.subTest(length=len(value)), self.assertRaises(reference.Refused):
                reference.library_bytes(self.path)
        self.loader.assert_not_called()

    def test_relative_missing_symlink_directory_and_fifo_refuse_without_loading(self):
        link = self.private / "leaf-link.so"
        link.symlink_to(self.path)
        dangling = self.private / "dangling.so"
        dangling.symlink_to(self.private / "missing")
        fifo = self.private / "owned-fifo.so"
        os.mkfifo(fifo, 0o600)
        for path in (Path("relative.so"), self.private / "missing", link, dangling, self.private, fifo):
            with self.subTest(path=path.name), self.assertRaises((reference.Refused, OSError)):
                reference.library_bytes(path)
        self.loader.assert_not_called()

    def test_nofollow_nonblocking_descriptor_is_closed_on_success_or_refusal(self):
        actual_open = os.open
        for value in (ELF_FIXTURE, b"wrong-header"):
            self.path.write_bytes(value)
            observed = []
            def opened(path, flags, *args, **kwargs):
                self.assertEqual(flags & (os.O_NOFOLLOW | os.O_NONBLOCK), os.O_NOFOLLOW | os.O_NONBLOCK)
                fd = actual_open(path, flags, *args, **kwargs)
                observed.append(fd)
                return fd
            with mock.patch.object(reference.os, "open", side_effect=opened):
                if value == ELF_FIXTURE:
                    reference.library_bytes(self.path)
                else:
                    with self.assertRaises(reference.Refused):
                        reference.library_bytes(self.path)
            self.assertEqual(len(observed), 1)
            with self.assertRaises(OSError):
                os.fstat(observed[0])

    def test_metadata_mutations_during_read_refuse(self):
        before = self.path.stat()
        fields = {"st_size": before.st_size, "st_mtime_ns": before.st_mtime_ns,
                  "st_ctime_ns": before.st_ctime_ns}
        for field in fields:
            changed = SimpleNamespace(**{**fields, field: fields[field] + 1})
            with self.subTest(field=field), mock.patch.object(reference.os, "fstat", side_effect=[before, changed]):
                with self.assertRaises(reference.Refused):
                    reference.library_bytes(self.path)
        self.loader.assert_not_called()

    def test_wrong_malformed_and_missing_digests_never_load_library(self):
        for digest in ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64, "a" * 64 + "\n", "0" * 64):
            with self.subTest(length=len(digest)), self.assertRaises(reference.Refused):
                reference.Lib(self.path, digest)
        for path in (self.private / "missing.so", Path("relative.so")):
            with self.subTest(path=path.name), self.assertRaises((reference.Refused, OSError)):
                reference.Lib(path, self.digest)
        self.loader.assert_not_called()

    @staticmethod
    def fake_library(*, version=(3, 2, 16), error=None, missing=None):
        class Library:
            def __init__(self):
                self.functions = {}

            def __getattr__(self, name):
                if name == missing:
                    raise AttributeError("fixed missing ABI symbol")
                if name not in self.functions:
                    if name == "olm_get_library_version":
                        def fill_version(*pointers):
                            for pointer, value in zip(pointers, version):
                                ct.cast(pointer, ct.POINTER(ct.c_uint8))[0] = value
                        function = mock.Mock(side_effect=fill_version)
                    else:
                        result = ct.c_size_t(-1).value if name == "olm_error" and error is None else (error or 0)
                        function = mock.Mock(return_value=result)
                    self.functions[name] = function
                return self.functions[name]
        return Library()

    def test_matching_hash_loads_only_exact_path_and_binds_typed_mock_abi(self):
        native = self.fake_library()
        with mock.patch.object(reference.ct, "CDLL", return_value=native) as loaded:
            library = reference.Lib(self.path, self.digest)
        loaded.assert_called_once_with(str(self.path))
        self.assertEqual(library.error, ct.c_size_t(-1).value)
        self.assertEqual(library.fn["olm_get_library_version"].argtypes, [ct.POINTER(ct.c_uint8)] * 3)
        self.assertIsNone(library.fn["olm_get_library_version"].restype)
        self.assertEqual(library.fn["olm_session"].argtypes, [ct.c_void_p])
        self.assertIs(library.fn["olm_session"].restype, ct.c_void_p)
        self.assertIs(library.fn["olm_session_last_error_code"].restype, ct.c_int)
        self.assertEqual(len(library.fn["olm_create_outbound_session"].argtypes), 8)
        self.assertEqual(len(library.fn["olm_decrypt"].argtypes), 6)

    def test_wrong_library_version_error_sentinel_or_missing_symbol_refuse(self):
        for native, error in ((self.fake_library(version=(3, 2, 15)), reference.Refused),
                              (self.fake_library(version=(3, 3, 16)), reference.Refused),
                              (self.fake_library(error=0), reference.Refused),
                              (self.fake_library(missing="olm_decrypt"), AttributeError)):
            with mock.patch.object(reference.ct, "CDLL", return_value=native), self.assertRaises(error):
                reference.Lib(self.path, self.digest)

    def test_library_buffer_bounds_and_crypto_error_classification_are_not_success(self):
        # No ctypes load: exercise only fixed helper control flow with mock ABI results.
        library = reference.Lib.__new__(reference.Lib)
        library.error = ct.c_size_t(-1).value
        library.fn = {"olm_session_last_error_code": mock.Mock()}
        self.assertEqual(len(library.buffer(0)), 1)
        self.assertEqual(len(library.buffer(reference.MAX_BUFFER)), reference.MAX_BUFFER)
        for size in (-1, reference.MAX_BUFFER + 1, True, 1.0):
            with self.subTest(size=size), self.assertRaises(reference.Refused):
                library.buffer(size)
        self.assertEqual(library.ok(0), 0)
        with self.assertRaises(reference.Refused):
            library.ok(library.error)
        session = SimpleNamespace(pointer=1)
        self.assertEqual(library.crypto(session, 0), 0)
        library.fn["olm_session_last_error_code"].assert_not_called()
        for code in (3, 4, 5, 6):
            library.fn["olm_session_last_error_code"].return_value = code
            with self.subTest(code=code), self.assertRaises(reference.CryptoRejected):
                library.crypto(session, library.error)
        for code in (0, 1, 2, 7, 99):
            library.fn["olm_session_last_error_code"].return_value = code
            with self.subTest(code=code), self.assertRaises(reference.Refused):
                library.crypto(session, library.error)
        self.loader.assert_not_called()


class ImportAndCliTests(WithoutLibrary):
    def test_import_has_no_library_load_or_protocol_output(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            loaded = runpy.run_path(str(Path(reference.__file__)), run_name="olm_reference_import_test")
        self.assertEqual(loaded["MAX_FRAME"], 65423)
        self.assertEqual((stdout.getvalue(), stderr.getvalue()), ("", ""))
        self.loader.assert_not_called()

    def invoke(self, args, *, platform="linux", library=None, error=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(reference.sys, "argv", ["olm_reference.py", *args]), \
                mock.patch.object(reference.sys, "platform", platform), \
                mock.patch.object(reference, "Lib", return_value=library, side_effect=error) as constructor, \
                mock.patch.object(reference, "serve") as serve, \
                redirect_stdout(stdout), redirect_stderr(stderr):
            # main() references .buffer only on successful dispatch.
            stdout.buffer, stderr.buffer = io.BytesIO(), io.BytesIO()
            result = reference.main()
        self.assertEqual((stdout.getvalue(), stderr.getvalue(), stdout.buffer.getvalue()), ("", "", b""))
        return result, constructor, serve

    def test_invalid_cli_or_platform_refuses_before_library_and_serve(self):
        for args in ([], ["--help"], ["--serve", "extra"], ["--library", "NEVER-ECHO"], ["--serve=1"]):
            with self.subTest(args=args):
                code, constructor, serve = self.invoke(args)
                self.assertEqual(code, 2)
                constructor.assert_not_called()
                serve.assert_not_called()
        code, constructor, serve = self.invoke(["--serve"], platform="win32")
        self.assertEqual(code, 2)
        constructor.assert_not_called()
        serve.assert_not_called()
        self.loader.assert_not_called()

    def test_only_serve_uses_fixed_internal_environment_names(self):
        library = object()
        environment = {"WOBBEGONG_OLM_REFERENCE_LIBRARY": "/fixed/nonexecuted.so",
                       "WOBBEGONG_OLM_REFERENCE_SHA256": "a" * 64,
                       "WOBBEGONG_LIBOLM": "/not-a-helper-input.so",
                       "WOBBEGONG_LIBOLM_SHA256": "b" * 64}
        with mock.patch.dict(os.environ, environment, clear=True):
            code, constructor, serve = self.invoke(["--serve"], library=library)
        self.assertEqual(code, 0)
        constructor.assert_called_once_with(Path("/fixed/nonexecuted.so"), "a" * 64)
        self.assertIs(serve.call_args.args[0], library)
        serve.assert_called_once()
        self.loader.assert_not_called()

    def test_loader_failures_are_silent_fixed_refusal_without_protocol_dispatch(self):
        errors = (reference.Refused(), reference.CryptoRejected(), OSError("NEVER-ECHO /private/path"),
                  ValueError("NEVER-ECHO"), KeyError("NEVER-ECHO"), TypeError("NEVER-ECHO"),
                  AttributeError("NEVER-ECHO ABI symbol"))
        for error in errors:
            with self.subTest(error=type(error).__name__):
                code, constructor, serve = self.invoke(["--serve"], error=error)
                self.assertEqual(code, 2)
                constructor.assert_called_once()
                serve.assert_not_called()


class HelperCleanupTests(WithoutLibrary):
    def test_object_close_detaches_and_wipes_memory_even_when_clear_refuses(self):
        for fail in (False, True):
            with self.subTest(fail=fail):
                obj = reference.Object.__new__(reference.Object)
                obj.memory = ct.create_string_buffer(b"synthetic-public-object-memory")
                obj.pointer, obj.kind = 123, "session"
                def cleared(pointer):
                    self.assertEqual(pointer, 123)
                    self.assertIsNone(obj.pointer, "detach before attempting foreign clear")
                    return 0
                clear = mock.Mock(side_effect=cleared)
                obj.lib = SimpleNamespace(fn={"olm_clear_session": clear},
                                          ok=mock.Mock(side_effect=reference.Refused() if fail else None))
                if fail:
                    with self.assertRaises(reference.Refused):
                        obj.close()
                else:
                    obj.close()
                self.assertIsNone(obj.pointer)
                self.assertEqual(obj.memory.raw, b"\x00" * ct.sizeof(obj.memory))
                obj.close()
                clear.assert_called_once_with(123)

    def fake_serve_objects(self, *, account_error=False, session_error=False, clone_error=False):
        # Fixed object doubles exercise cleanup only; no real Olm operation occurs.
        account = SimpleNamespace(pointer=1, close=mock.Mock(
            side_effect=reference.Refused() if account_error else None))
        session = SimpleNamespace(pointer=2, close=mock.Mock(
            side_effect=reference.Refused() if session_error else None))
        copied_account = SimpleNamespace(pointer=3, close=mock.Mock())
        copied_session = SimpleNamespace(pointer=4, close=mock.Mock())
        public = base64.b64encode(b"\x11" * 32).rstrip(b"=").decode("ascii")
        def output(name, _obj):
            if name == "olm_account_identity_keys":
                return json.dumps({"curve25519": public, "ed25519": public}).encode("ascii")
            if name == "olm_account_one_time_keys":
                return json.dumps({"curve25519": {"fixed": public}}).encode("ascii")
            if name == "olm_session_id":
                return b"fixed-synthetic-session-id"
            raise AssertionError("unexpected fixture output")
        lib = SimpleNamespace(
            new_account=mock.Mock(return_value=account), output=mock.Mock(side_effect=output),
            fn={"olm_create_outbound_session_random_length": mock.Mock(return_value=32),
                "olm_create_outbound_session": mock.Mock(return_value=0)},
            random=mock.Mock(return_value=b"synthetic-only"), ok=mock.Mock(),
            clone=mock.Mock(side_effect=[copied_account,
                reference.Refused() if clone_error else copied_session]),
        )
        return lib, account, session, copied_account, copied_session

    @staticmethod
    def outbound_then(command):
        key = b"11" * 32
        return io.BytesIO(b"OUTBOUND " + key + b" " + key + b"\n" + command)

    def test_final_cleanup_attempts_session_after_account_clear_failure(self):
        lib, account, session, _, _ = self.fake_serve_objects(account_error=True)
        with mock.patch.object(reference, "Object", return_value=session), self.assertRaises(reference.Refused):
            reference.serve(lib, self.outbound_then(b"UNKNOWN\n"), io.BytesIO())
        account.close.assert_called_once()
        session.close.assert_called_once()
        lib.clone.assert_not_called()

    def test_restore_cleanup_owns_both_clones_before_original_close_failure(self):
        for failing in ("account", "session"):
            with self.subTest(failing=failing):
                lib, account, session, copied_account, copied_session = self.fake_serve_objects(
                    account_error=failing == "account", session_error=failing == "session")
                outgoing = io.BytesIO()
                with mock.patch.object(reference, "Object", return_value=session), self.assertRaises(reference.Refused):
                    reference.serve(lib, self.outbound_then(b"RESTORE\n"), outgoing)
                account.close.assert_called_once()
                session.close.assert_called_once()
                copied_account.close.assert_called_once()
                copied_session.close.assert_called_once()
                self.assertNotIn(b"RESTORED", outgoing.getvalue())
                self.assertNotIn(b"DONE", outgoing.getvalue())

    def test_failed_second_restore_clone_closes_first_clone_and_originals(self):
        lib, account, session, copied_account, copied_session = self.fake_serve_objects(clone_error=True)
        with mock.patch.object(reference, "Object", return_value=session), self.assertRaises(reference.Refused):
            reference.serve(lib, self.outbound_then(b"RESTORE\n"), io.BytesIO())
        copied_account.close.assert_called_once()
        copied_session.close.assert_not_called()
        account.close.assert_called_once()
        session.close.assert_called_once()

    def test_over_limit_protocol_line_refuses_before_session_creation(self):
        lib, account, session, _, _ = self.fake_serve_objects()
        outgoing = io.BytesIO()
        with mock.patch.object(reference, "Object", return_value=session) as created, \
                self.assertRaises(reference.Refused):
            reference.serve(lib, io.BytesIO(b"x" * (reference.MAX_LINE + 1)), outgoing)
        created.assert_not_called()
        lib.clone.assert_not_called()
        account.close.assert_called_once()
        session.close.assert_not_called()
        self.assertEqual(len(outgoing.getvalue()), 212)
        self.assertEqual(outgoing.getvalue().count(b"\n"), 1)


class RunnerAdmissionTests(WithoutLibrary):
    """Mocked child output checks runner admission, not cryptographic success."""

    def setUp(self):
        super().setUp()
        self.temporary = tempfile.TemporaryDirectory(prefix="wobbegong-olm-run-unit.")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name)
        self.library = self.private / "nonexecuted-library.so"
        self.library.write_bytes(ELF_FIXTURE)
        self.digest = hashlib.sha256(ELF_FIXTURE).hexdigest()
        self.helper = self.private / "nonexecuted-helper.py"
        self.helper_bytes = b"raise AssertionError('copied test fixture must not execute')\n"
        self.helper.write_bytes(self.helper_bytes)
        self.cargo = self.private / "nonexecuted-cargo"
        self.cargo.write_bytes(b"synthetic tool path only")
        self.environment = {
            "PATH": "/fixed/bin", "HOME": "/fixed/home", "CARGO_HOME": "/fixed/cargo-home",
            "RUSTUP_HOME": "/fixed/rustup-home", "CARGO_TARGET_DIR": "/fixed/build",
            "WOBBEGONG_LIBOLM": str(self.library), "WOBBEGONG_LIBOLM_SHA256": self.digest,
            "WOBBEGONG_OLM_REFERENCE_PYTHON": "/untrusted/python",
            "WOBBEGONG_OLM_REFERENCE_HELPER": "/untrusted/helper",
            "WOBBEGONG_OLM_REFERENCE_LIBRARY": "/untrusted/library",
            "WOBBEGONG_OLM_REFERENCE_SHA256": "f" * 64,
            "LD_PRELOAD": "/untrusted/preload", "PYTHONPATH": "/untrusted/pythonpath",
            "SECRET_TEST_SENTINEL": "never-echo",
        }
        self.result = command_runner.CommandResult(0, RUN_SUCCESS)
        self.commands = []
        self.after_dispatch = lambda _options: None
        self.original_command = runner._command
        for patcher in (
                mock.patch.dict(os.environ, self.environment, clear=True),
                mock.patch.object(runner, "HELPER", self.helper),
                mock.patch.object(runner.shutil, "which", return_value=str(self.cargo)),
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no runner test child"))):
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(runner, "_command", side_effect=self.command)
        self.command_mock = patcher.start()
        self.addCleanup(patcher.stop)

    def command(self, args, **options):
        options = {**options, "env": dict(options["env"])}
        self.commands.append((list(args), options))
        for name, content in (("HELPER", self.helper_bytes), ("LIBRARY", ELF_FIXTURE)):
            staged = Path(options["env"]["WOBBEGONG_OLM_REFERENCE_" + name])
            self.assertEqual(staged.read_bytes(), content)
            self.assertEqual(staged.stat().st_mode & 0o777, 0o600)
            self.assertEqual(staged.parent.stat().st_mode & 0o777, 0o700)
        self.after_dispatch(options)
        return self.result

    def assert_staging_removed(self):
        for _, options in self.commands:
            path = Path(options["env"]["WOBBEGONG_OLM_REFERENCE_HELPER"])
            self.assertFalse(path.parent.exists())

    def test_fixed_cargo_command_environment_staging_and_closed_report(self):
        self.assertIs(self.original_command, command_runner._command)
        self.assertEqual(runner.MARKERS, RUN_MARKERS)
        report = runner.run()
        self.assertEqual(len(self.commands), 1)
        args, options = self.commands[0]
        self.assertEqual(args, [str(self.cargo.resolve()), "test", "--locked", "--offline", "-p",
            "wobbegong-secure-endpoint", "--features", "integration-evidence", "--lib",
            "integration_evidence::olm_interop::", "--", "--include-ignored", "--nocapture", "--test-threads=1"])
        self.assertEqual(options["cwd"], runner.ROOT)
        self.assertEqual(options["timeout"], 600)
        self.assertEqual(set(options), {"cwd", "env", "timeout"})
        env = options["env"]
        self.assertEqual(set(env), {
            "PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "CARGO_TARGET_DIR", "LANG", "LC_ALL",
            "CARGO_TERM_COLOR", "CARGO_NET_OFFLINE", "OPENSSL_CONF", "WOBBEGONG_OLM_REFERENCE_PYTHON",
            "WOBBEGONG_OLM_REFERENCE_HELPER", "WOBBEGONG_OLM_REFERENCE_LIBRARY", "WOBBEGONG_OLM_REFERENCE_SHA256",
        })
        self.assertEqual(env["WOBBEGONG_OLM_REFERENCE_PYTHON"], str(Path(runner.sys.executable).resolve()))
        self.assertEqual(env["WOBBEGONG_OLM_REFERENCE_SHA256"], self.digest)
        self.assertEqual((env["LANG"], env["LC_ALL"], env["CARGO_NET_OFFLINE"]), ("C", "C", "true"))
        self.assertNotEqual(env["WOBBEGONG_OLM_REFERENCE_HELPER"], str(self.helper))
        self.assertNotEqual(env["WOBBEGONG_OLM_REFERENCE_LIBRARY"], str(self.library))
        self.assertEqual(report, {
            "status": "passed", "libolm_version": "3.2.16", "library_sha256": self.digest,
            "helper_sha256": hashlib.sha256(self.helper_bytes).hexdigest(), "rust_tests": 3,
            "committed_sender_messages": 4, "fixture_normal_sends": 4, "reference_replies": 6,
            "rust_native_rejections": 27, "libolm_native_rejections": 26,
            "production_enabled": False, "qualified_review": False,
        })
        self.assert_staging_removed()
        self.loader.assert_not_called()

    def test_missing_environment_or_wrong_platform_is_backend_unavailable_before_reads(self):
        for missing in ("WOBBEGONG_LIBOLM", "WOBBEGONG_LIBOLM_SHA256"):
            with self.subTest(missing=missing), mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(runner, "_read_regular") as read, \
                    mock.patch.object(runner.tempfile, "TemporaryDirectory") as allocate:
                retained = "WOBBEGONG_LIBOLM_SHA256" if missing == "WOBBEGONG_LIBOLM" else "WOBBEGONG_LIBOLM"
                os.environ[retained] = self.environment[retained]
                with self.assertRaises(runner.BackendUnavailable):
                    runner.run()
                read.assert_not_called()
                allocate.assert_not_called()
        with mock.patch.object(runner.sys, "platform", "win32"), \
                mock.patch.object(runner, "_read_regular") as read:
            with self.assertRaises(runner.BackendUnavailable):
                runner.run()
            read.assert_not_called()
        self.command_mock.assert_not_called()
        self.loader.assert_not_called()

    def test_relative_library_and_malformed_digest_refuse_before_any_read_or_allocation(self):
        for path, digest in (("relative.so", self.digest), (str(self.library), ""),
                             (str(self.library), "a" * 63), (str(self.library), "A" * 64),
                             (str(self.library), "a" * 64 + "\n")):
            with self.subTest(path=Path(path).name, digest_length=len(digest)), \
                    mock.patch.dict(os.environ, {"WOBBEGONG_LIBOLM": path, "WOBBEGONG_LIBOLM_SHA256": digest}), \
                    mock.patch.object(runner, "_read_regular") as read, \
                    mock.patch.object(runner.tempfile, "TemporaryDirectory") as allocate:
                with self.assertRaises(runner.InteropRefused):
                    runner.run()
                read.assert_not_called()
                allocate.assert_not_called()
        self.command_mock.assert_not_called()
        self.loader.assert_not_called()

    def test_wrong_digest_refuses_before_helper_read_library_load_or_process(self):
        with mock.patch.dict(os.environ, {"WOBBEGONG_LIBOLM_SHA256": "0" * 64}), \
                mock.patch.object(runner, "_read_regular", wraps=runner._read_regular) as read, \
                mock.patch.object(runner.tempfile, "TemporaryDirectory") as allocate:
            with self.assertRaises(runner.InteropRefused):
                runner.run()
            read.assert_called_once_with(self.library, LIBRARY_LIMIT)
            allocate.assert_not_called()
        self.command_mock.assert_not_called()
        self.loader.assert_not_called()

    def test_nonelf_or_overlimit_library_and_overlimit_helper_refuse_before_process(self):
        for target, contents in ((self.library, b"not-an-ELF"),
                                 (self.library, ELF_FIXTURE + b"x" * LIBRARY_LIMIT),
                                 (self.helper, b"x" * (64 * 1024 + 1))):
            with self.subTest(target=target.name, length=len(contents)):
                self.library.write_bytes(ELF_FIXTURE)
                self.helper.write_bytes(self.helper_bytes)
                target.write_bytes(contents)
                digest = hashlib.sha256(self.library.read_bytes()).hexdigest()
                with mock.patch.dict(os.environ, {"WOBBEGONG_LIBOLM_SHA256": digest}), \
                        mock.patch.object(runner.tempfile, "TemporaryDirectory") as allocate:
                    with self.assertRaises(runner.InteropRefused):
                        runner.run()
                    allocate.assert_not_called()
        self.command_mock.assert_not_called()

    def test_missing_cargo_is_backend_unavailable_without_staging(self):
        with mock.patch.object(runner.shutil, "which", return_value=None), \
                mock.patch.object(runner.tempfile, "TemporaryDirectory") as allocate:
            with self.assertRaises(runner.BackendUnavailable):
                runner.run()
            allocate.assert_not_called()
        self.command_mock.assert_not_called()

    def test_nonzero_exit_cannot_pass_complete_markers_and_summary(self):
        for code in (1, -9):
            with self.subTest(code=code):
                self.result = command_runner.CommandResult(code, RUN_SUCCESS)
                with self.assertRaises(runner.InteropRefused):
                    runner.run()
        self.assert_staging_removed()

    def test_each_marker_must_have_exact_counters_and_one_complete_standalone_line(self):
        for marker in RUN_MARKERS:
            for replacement in (b"", marker + b"\n" + marker, b"prefix" + marker,
                                marker + b"suffix", marker.replace(b"-v1:", b"-v2:"),
                                marker[:-1] + b"0", marker + b"\r"):
                with self.subTest(marker=marker, replacement=replacement):
                    self.result = command_runner.CommandResult(0, RUN_SUCCESS.replace(marker, replacement))
                    with self.assertRaises(runner.InteropRefused):
                        runner.run()
        self.assert_staging_removed()

    def test_exactly_one_full_passing_summary_is_required(self):
        for replacement in (b"", RUN_SUMMARY * 2, RUN_SUMMARY + b"\n" + RUN_SUMMARY,
                            b"prefix" + RUN_SUMMARY, RUN_SUMMARY + b"suffix",
                            RUN_SUMMARY.replace(b"3 passed", b"2 passed"),
                            RUN_SUMMARY.replace(b"0 failed", b"1 failed"),
                            RUN_SUMMARY.replace(b"0 ignored", b"1 ignored"),
                            RUN_SUMMARY.replace(b"0 measured", b"1 measured")):
            with self.subTest(replacement=replacement):
                self.result = command_runner.CommandResult(0, RUN_SUCCESS.replace(RUN_SUMMARY, replacement))
                with self.assertRaises(runner.InteropRefused):
                    runner.run()
        self.assert_staging_removed()

    def test_changed_original_or_staged_helper_or_library_refuses_and_cleans(self):
        for target in ("original-helper", "original-library", "staged-helper", "staged-library"):
            with self.subTest(target=target):
                self.library.write_bytes(ELF_FIXTURE)
                self.helper.write_bytes(self.helper_bytes)
                def alter(options):
                    paths = {"original-helper": self.helper, "original-library": self.library,
                             "staged-helper": Path(options["env"]["WOBBEGONG_OLM_REFERENCE_HELPER"]),
                             "staged-library": Path(options["env"]["WOBBEGONG_OLM_REFERENCE_LIBRARY"])}
                    path = paths[target]
                    path.write_bytes(path.read_bytes() + b"changed")
                self.after_dispatch = alter
                with self.assertRaises(runner.InteropRefused):
                    runner.run()
        self.assert_staging_removed()

    def test_command_failure_removes_staged_files_and_preserves_originals(self):
        def fail(_options):
            raise runner.InteropRefused()
        self.after_dispatch = fail
        with self.assertRaises(runner.InteropRefused):
            runner.run()
        self.assert_staging_removed()
        self.assertEqual(self.helper.read_bytes(), self.helper_bytes)
        self.assertEqual(self.library.read_bytes(), ELF_FIXTURE)


class RunnerCliTests(WithoutLibrary):
    def invoke(self, args, *, result=None, error=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(runner, "run", return_value=result, side_effect=error) as run, \
                redirect_stdout(stdout), redirect_stderr(stderr):
            code = runner.main(args)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(stdout.getvalue().count("\n"), 1)
        return code, json.loads(stdout.getvalue()), run

    def test_empty_and_offline_only_dispatch_with_content_free_result(self):
        report = {"status": "passed", "production_enabled": False, "qualified_review": False}
        for args in ([], ["--offline"]):
            code, value, run = self.invoke(args, result=report)
            self.assertEqual((code, value), (0, report))
            run.assert_called_once_with()
        for args in (["--help"], ["--online"], ["--offline", "--offline"], ["--library", "NEVER-ECHO"]):
            code, value, run = self.invoke(args)
            self.assertEqual((code, value), (2, {"status": "InteropRefused", "production_enabled": False}))
            run.assert_not_called()

    def test_absent_backend_maps_to_three_and_other_failures_are_redacted_two(self):
        for error in (runner.InteropRefused(), OSError("NEVER-ECHO /private/path"),
                      ValueError("NEVER-ECHO"), subprocess.TimeoutExpired("NEVER-ECHO", 1),
                      subprocess.CalledProcessError(1, "NEVER-ECHO", output=b"NEVER-ECHO")):
            with self.subTest(error=type(error).__name__):
                code, value, _ = self.invoke([], error=error)
                self.assertEqual((code, value), (2, {"status": "InteropRefused", "production_enabled": False}))
        code, value, _ = self.invoke([], error=runner.BackendUnavailable())
        self.assertEqual((code, value), (3, {"status": "BackendUnavailable", "production_enabled": False}))

    def test_actual_absent_environment_cli_never_reads_or_launches(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(runner, "_read_regular") as read, \
                mock.patch.object(runner, "_command") as command, \
                redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(runner.main([]), 3)
        self.assertEqual(json.loads(stdout.getvalue()), {"status": "BackendUnavailable", "production_enabled": False})
        self.assertEqual(stderr.getvalue(), "")
        read.assert_not_called()
        command.assert_not_called()
        self.loader.assert_not_called()

    def test_runner_import_never_loads_library_or_executes_command(self):
        spec = importlib.util.spec_from_file_location("scripts.olm_runner_import_fixture", runner.__file__)
        module = importlib.util.module_from_spec(spec)
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no import-time process")):
            spec.loader.exec_module(module)
        self.assertEqual(module.MARKERS, RUN_MARKERS)
        self.loader.assert_not_called()


@unittest.skipUnless(os.environ.get("WOBBEGONG_RUN_OLM_INTEROP_TESTS") == "1",
                     "explicit WOBBEGONG_RUN_OLM_INTEROP_TESTS=1 required")
class NativeHelperAdmissionTests(unittest.TestCase):
    """Native startup/admission only; these tests do not prove message exchange."""

    @classmethod
    def setUpClass(cls):
        configured = os.environ.get("WOBBEGONG_LIBOLM")
        digest = os.environ.get("WOBBEGONG_LIBOLM_SHA256")
        if not configured or not digest:
            raise AssertionError("explicit native Olm opt-in requires a prepared library and digest")
        cls.library = Path(configured)
        if not cls.library.is_absolute() or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise AssertionError("explicit native Olm inputs are malformed")
        cls.digest = digest
        cls.python = str(Path(runner.sys.executable).resolve())
        cls.helper = str(Path(reference.__file__).resolve())

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wobbegong-olm-native-admission.")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name)

    def invoke(self, args, data=b"", *, digest=None, library=None):
        environment = command_runner._environment()
        environment.update({"WOBBEGONG_OLM_REFERENCE_LIBRARY": str(self.library if library is None else library),
                            "WOBBEGONG_OLM_REFERENCE_SHA256": self.digest if digest is None else digest})
        return command_runner._command([self.python, "-I", "-S", self.helper, *args],
                                       cwd=self.private, env=environment, input=data,
                                       timeout=5, limit=200000)

    def assert_only_hello(self, result):
        self.assertEqual(result.returncode, 2)
        self.assertEqual(len(result.output), 212)
        self.assertEqual(result.output.count(b"\n"), 1)
        self.assertTrue(result.output.endswith(b"\n"))
        fields = result.output[:-1].split(b" ")
        self.assertEqual(len(fields), 4)
        self.assertEqual(fields[0], b"OLM-REFERENCE-V1")
        for key in fields[1:]:
            self.assertEqual(len(key), 64)
            self.assertEqual(len(reference.unhex(key, 32)), 32)
        self.assertNotIn(b"DONE", result.output)
        self.assertNotIn(b"OPENED", result.output)

    def test_real_version_pinned_startup_then_eof_emits_only_valid_hello(self):
        # Successful startup includes Lib's exact 3.2.16 version/ABI checks.
        # EOF still refuses: a greeting is not a passing exchange campaign.
        self.assert_only_hello(self.invoke(["--serve"]))

    def test_wrong_cli_refuses_with_no_library_greeting_or_diagnostic(self):
        for args in ([], ["--help"], ["--serve", "extra"], ["--serve=1"], ["--library", "NEVER-ECHO"]):
            with self.subTest(args=args):
                self.assertEqual(self.invoke(args), command_runner.CommandResult(2, b""))

    def test_malformed_crlf_unknown_and_early_done_refuse_after_only_hello(self):
        wrong_profile = bytearray(reference.frame(0, b"synthetic"))
        wrong_profile[5] = 3
        inputs = (
            b"\n", b"UNKNOWN\n", b"UNKNOWN\r\n", b"DONE\n", b"DONE extra\n",
            b"REPLY 0\n", b"RESTORE\n", b"OUTBOUND 00 00\n",
            b"OUTBOUND " + b"AA" * 32 + b" " + b"11" * 32 + b"\n",
            b"ACCEPT " + b"11" * 32 + b" " + bytes(wrong_profile).hex().encode("ascii") + b"\n",
        )
        for index, data in enumerate(inputs):
            with self.subTest(case=index):
                self.assert_only_hello(self.invoke(["--serve"], data))

    def test_exact_maximum_unterminated_input_refuses_after_only_hello(self):
        # MAX_LINE+1 is tested with a stream double: the shared supervisor's
        # MAX_FIXTURE input bound is itself exactly MAX_LINE bytes.
        self.assertEqual(command_runner.MAX_FIXTURE, reference.MAX_LINE)
        self.assert_only_hello(self.invoke(["--serve"], b"x" * reference.MAX_LINE))

    def test_wrong_malformed_or_missing_digest_refuses_without_hello(self):
        for digest in ("0" * 64, "A" * 64, "", self.digest[:-1]):
            with self.subTest(digest_length=len(digest)):
                self.assertEqual(self.invoke(["--serve"], digest=digest), command_runner.CommandResult(2, b""))

    def test_absent_library_refuses_without_hello(self):
        self.assertEqual(self.invoke(["--serve"], library=self.private / "missing.so"),
                         command_runner.CommandResult(2, b""))


if __name__ == "__main__":
    unittest.main()
