"""Fixed public identity vectors; pure preparation is not authentication."""

from __future__ import annotations

from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
import builtins
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import validate_secure_identity_wire as wire
from scripts import verify_secure_identity_crypto as interop


VECTOR_FILE = Path(__file__).resolve().parent.parent / "docs/schemas/secure-v1/vectors/positive-v1.txt"
CREDENTIAL = "DEVICE-ROLE-CREDENTIAL-POSITIVE-001"
GENESIS = "IDENTITY-GENESIS-POSITIVE-001"
TRANSITION = "DEVICE-TRANSITION-V2-POSITIVE-001"
HISTORY = "IDENTITY-HISTORY-POSITIVE-001"
IDENTITY_IDS = (CREDENTIAL, GENESIS, TRANSITION, HISTORY)
MANIFEST_DOMAIN = b"wobbegong.secure-v1.device-manifest\0"
REPORT_SCHEMA = "wobbegong-identity-crypto-interop-v1"
REPORT_SCOPE = "published-identity-fixtures-only"


def block(blob, vector):
    marker = b"vector=" + vector.encode("ascii") + b"\n"
    matches = [part for part in blob.split(b"\n\n") if part.startswith(marker)]
    if len(matches) != 1:
        raise AssertionError("test fixture must identify exactly one public vector")
    return matches[0]


def fields(blob, vector):
    return dict(line.decode("ascii").split("=", 1) for line in block(blob, vector).splitlines())


def field_bytes(blob, vector, name):
    value = fields(blob, vector)[name]
    if not value.startswith("HEX(") or not value.endswith(")"):
        raise AssertionError("selected identity fixture must be explicit hexadecimal")
    return bytes.fromhex(value[4:-1])


def replace_field(blob, vector, name, value):
    original = block(blob, vector)
    prefix = name.encode("ascii") + b"="
    lines = original.splitlines()
    matching = [index for index, line in enumerate(lines) if line.startswith(prefix)]
    if len(matching) != 1:
        raise AssertionError("test mutation must select exactly one field")
    index = matching[0]
    if value is None:
        del lines[index]
    else:
        lines[index] = prefix + value.encode("ascii")
    return blob.replace(original, b"\n".join(lines), 1)


def replace_bytes(blob, vector, name, data):
    return replace_field(blob, vector, name, "HEX(" + data.hex() + ")")


def plain(node):
    if node.kind == "map":
        return {key: plain(value) for key, value in node.value.items()}
    if node.kind == "array":
        return [plain(value) for value in node.value]
    return node.value


def decoded(blob, vector):
    return plain(wire.decode_canonical(field_bytes(blob, vector, "segments")))


def head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    for size, additional in ((1, 24), (2, 25), (4, 26), (8, 27)):
        if value < 1 << (8 * size):
            return bytes([(major << 5) | additional]) + value.to_bytes(size, "big")
    raise ValueError("test integer is out of range")


def cbor(value):
    if type(value) is int and value >= 0:
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(key) + cbor(item) for key, item in sorted(value.items()))
    raise TypeError("unsupported test CBOR value")


def flip(data, index=0):
    changed = bytearray(data)
    changed[index] ^= 1
    return bytes(changed)


class PureIdentityCryptoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = VECTOR_FILE.read_bytes()

    def assert_refused_before_backend(self, blob):
        with mock.patch.object(interop, "_load_backend", side_effect=AssertionError("bad shape must not import crypto")) as backend:
            for operation in (interop.prepare_vectors, interop.verify_vectors):
                with self.assertRaises(interop.CryptoInteropError) as error:
                    operation(blob)
                self.assertEqual(str(error.exception), "identity crypto interoperability refused")
            backend.assert_not_called()

    def test_original_four_vectors_prepare_six_distinct_signatures_without_crypto(self):
        with mock.patch.object(interop, "_load_backend", side_effect=AssertionError("preparation is pure")) as backend:
            prepared = interop.prepare_vectors(self.blob)
        backend.assert_not_called()
        self.assertIsInstance(prepared.signatures, tuple)
        self.assertEqual(len(prepared.signatures), 6)
        self.assertEqual(tuple(case.label for case in prepared.signatures),
                         ("credential-07", "credential-08", "genesis", "enroll", "grant", "revoke"))
        self.assertEqual(len({case.label for case in prepared.signatures}), 6)
        self.assertEqual(len({case.signature for case in prepared.signatures}), 6)
        self.assertEqual(Counter(case.seed for case in prepared.signatures), {20: 1, 30: 1, 1: 1, 2: 3})
        recovery_public = decoded(self.blob, GENESIS)[3]
        for case in prepared.signatures:
            if case.message.startswith(b"wobbegong.secure-v1.device-transition\0"):
                self.assertEqual((case.seed, case.public), (2, recovery_public))
        self.assertEqual(prepared.source_sha256, hashlib.sha256(self.blob).hexdigest())
        for case in prepared.signatures:
            self.assertIsInstance(case.public, bytes)
            self.assertIsInstance(case.message, bytes)
            self.assertIsInstance(case.signature, bytes)
            self.assertEqual(len(case.public), 32)
            self.assertEqual(len(case.signature), 64)
        messages = {case.message for case in prepared.signatures}
        for vector in (CREDENTIAL, GENESIS, TRANSITION):
            self.assertIn(field_bytes(self.blob, vector, "signature_preimage"), messages)
        self.assertEqual(Counter(case.message.split(b"\0", 1)[0] for case in prepared.signatures), {
            b"wobbegong.secure-v1.device-credential": 2,
            b"wobbegong.secure-v1.identity-genesis": 1,
            b"wobbegong.secure-v1.device-transition": 3,
        })

    def test_four_manifest_preimages_link_each_published_predecessor_and_final_hash(self):
        prepared = interop.prepare_vectors(self.blob)
        history = decoded(self.blob, HISTORY)
        self.assertIsInstance(prepared.manifest_preimages, tuple)
        self.assertEqual(len(prepared.manifest_preimages), 4)
        for generation, preimage in enumerate(prepared.manifest_preimages, 1):
            self.assertTrue(preimage.startswith(MANIFEST_DOMAIN))
            self.assertEqual(preimage[len(MANIFEST_DOMAIN):len(MANIFEST_DOMAIN) + 8], generation.to_bytes(8, "big"))
            if generation <= 3:
                self.assertEqual(hashlib.sha256(preimage).digest(), history[3][generation - 1][4])
        final = prepared.manifest_preimages[-1]
        self.assertEqual(final, field_bytes(self.blob, HISTORY, "manifest_preimage"))
        self.assertEqual(hashlib.sha256(final).digest(), history[5])
        self.assertEqual(history[5], field_bytes(self.blob, HISTORY, "current_manifest_hash"))

    def test_each_required_vector_missing_or_duplicated_refuses_before_crypto(self):
        for vector in IDENTITY_IDS:
            selected = block(self.blob, vector)
            for mutation in (self.blob.replace(selected, b"", 1), self.blob + b"\n\n" + selected + b"\n"):
                with self.subTest(vector=vector, duplicate=len(mutation) > len(self.blob)):
                    self.assert_refused_before_backend(mutation)

    def test_selected_record_schema_expectation_duplicate_field_and_preimage_are_checked(self):
        for vector in IDENTITY_IDS:
            selected = block(self.blob, vector)
            cases = [replace_field(self.blob, vector, "schema", "untrusted-schema"),
                     replace_field(self.blob, vector, "expect", "reject"),
                     self.blob.replace(selected, selected + b"\n" + next(
                         line for line in selected.splitlines() if line.startswith(b"segments=")), 1)]
            preimage = "manifest_preimage" if vector == HISTORY else "signature_preimage"
            cases.extend([replace_field(self.blob, vector, preimage, None),
                          replace_bytes(self.blob, vector, preimage,
                                        flip(field_bytes(self.blob, vector, preimage)))])
            for index, mutation in enumerate(cases):
                with self.subTest(vector=vector, index=index):
                    self.assert_refused_before_backend(mutation)

    def test_selected_wire_rejects_trailing_noncanonical_duplicate_and_wrong_schema(self):
        for vector in IDENTITY_IDS:
            raw = field_bytes(self.blob, vector, "segments")
            value = decoded(self.blob, vector)
            wrong_schema = {**value, 0: 99}
            wrong_profile = {**value, 1: 3}
            duplicate = head(5, len(value) + 1) + cbor(0) + cbor(value[0]) + raw[1:]
            nonminimal = raw[:2] + b"\x18" + raw[2:]
            for name, mutation in (("trailing", raw + b"\0"), ("nonminimal", nonminimal),
                                   ("duplicate", duplicate), ("schema", cbor(wrong_schema)),
                                   ("profile", cbor(wrong_profile)), ("truncated", raw[:-1])):
                with self.subTest(vector=vector, mutation=name):
                    self.assert_refused_before_backend(replace_bytes(self.blob, vector, "segments", mutation))

    def test_history_generation_anchor_author_action_and_role_changes_refuse(self):
        cases = ("generation", "predecessor", "anchor", "author", "grant-target",
                 "grant-role", "revoke-target", "root", "final-generation", "final-digest")
        for mutation in cases:
            history = decoded(self.blob, HISTORY)
            grant = history[3][1]
            if mutation == "generation":
                grant[5] = 4
            elif mutation == "predecessor":
                grant[3] = 1
            elif mutation == "anchor":
                grant[4] = flip(grant[4])
            elif mutation == "author":
                grant[6] = bytes([9]) * 32
            elif mutation == "grant-target":
                grant[7][1] = bytes([7]) * 32
            elif mutation == "grant-role":
                grant[7][2] = 2
            elif mutation == "revoke-target":
                history[3][2][7][1] = bytes([8]) * 32
            elif mutation == "root":
                grant[2] = flip(grant[2])
            elif mutation == "final-generation":
                history[4] = 3
            else:
                history[5] = flip(history[5])
            with self.subTest(mutation=mutation):
                self.assert_refused_before_backend(replace_bytes(self.blob, HISTORY, "segments", cbor(history)))

    def test_credential_role_reuse_or_transcript_mutation_is_not_admitted(self):
        for role in range(3, 8):
            value = decoded(self.blob, CREDENTIAL)
            value[role] = value[4 if role == 3 else 3]
            with self.subTest(role=role):
                self.assert_refused_before_backend(replace_bytes(self.blob, CREDENTIAL, "segments", cbor(value)))
        value = decoded(self.blob, CREDENTIAL)
        value[3], value[4] = value[4], value[3]
        self.assert_refused_before_backend(replace_bytes(self.blob, CREDENTIAL, "segments", cbor(value)))

    def test_changed_published_manifest_and_recomputed_digest_cannot_replace_projection(self):
        changed = flip(field_bytes(self.blob, HISTORY, "manifest_preimage"), -1)
        digest = hashlib.sha256(changed).digest()
        history = decoded(self.blob, HISTORY)
        history[5] = digest
        mutation = replace_bytes(self.blob, HISTORY, "segments", cbor(history))
        mutation = replace_bytes(mutation, HISTORY, "manifest_preimage", changed)
        mutation = replace_bytes(mutation, HISTORY, "current_manifest_hash", digest)
        self.assert_refused_before_backend(mutation)

    def test_preparation_does_not_authenticate_a_structurally_valid_changed_signature(self):
        history = decoded(self.blob, HISTORY)
        history[3][1][8] = flip(history[3][1][8])
        mutation = replace_bytes(self.blob, HISTORY, "segments", cbor(history))
        self.assertEqual(wire.validate_bytes(cbor(history), 18), [])
        with mock.patch.object(interop, "_load_backend", side_effect=AssertionError("preparation is not crypto")) as backend:
            original = interop.prepare_vectors(self.blob)
            changed = interop.prepare_vectors(mutation)
        backend.assert_not_called()
        self.assertEqual(original.manifest_preimages, changed.manifest_preimages)
        self.assertEqual(sum(left.signature != right.signature for left, right in
                             zip(original.signatures, changed.signatures)), 1)
        self.assertEqual([(case.seed, case.public, case.message) for case in original.signatures],
                         [(case.seed, case.public, case.message) for case in changed.signatures])

    def test_unrelated_synthetic_ack_bytes_are_not_identity_signature_evidence(self):
        mutation = replace_field(self.blob, "DEVICE-ACK-POSITIVE-001", "segments", "HEX(00)")
        original = interop.prepare_vectors(self.blob)
        changed = interop.prepare_vectors(mutation)
        self.assertEqual(original.signatures, changed.signatures)
        self.assertEqual(original.manifest_preimages, changed.manifest_preimages)
        self.assertNotEqual(original.source_sha256, changed.source_sha256)

    def test_backend_unavailability_after_valid_preparation_is_an_error_not_success(self):
        with mock.patch.object(interop, "_load_backend", side_effect=interop.CryptoBackendUnavailable()) as backend:
            with self.assertRaises(interop.CryptoBackendUnavailable) as error:
                interop.verify_vectors(self.blob)
        backend.assert_called_once_with()
        self.assertEqual(str(error.exception), "identity crypto backend unavailable")

    def test_empty_nonascii_and_missing_history_metadata_refuse_before_backend(self):
        for mutation in (b"", b"\xff", replace_field(self.blob, HISTORY, "current_manifest_hash", None),
                         replace_field(self.blob, HISTORY, "current_generation", "3"),
                         replace_field(self.blob, HISTORY, "transition_count", "2")):
            with self.subTest(length=len(mutation)):
                self.assert_refused_before_backend(mutation)

    def test_source_and_wire_oversize_are_refused_before_crypto(self):
        self.assertEqual(interop.MAX_SOURCE_BYTES, 512 * 1024)
        self.assertLess(len(self.blob), interop.MAX_SOURCE_BYTES)
        self.assert_refused_before_backend(b"x" * (512 * 1024 + 1))
        large = replace_bytes(self.blob, CREDENTIAL, "segments", b"x" * 131073)
        self.assertLess(len(large), interop.MAX_SOURCE_BYTES)
        self.assert_refused_before_backend(large)
        self.assert_refused_before_backend(self.blob + b"\n" * 2049)
        extra = b"".join(f"vector=UNCLAIMED-{index}\nsegments=HEX(00)\n\n".encode("ascii")
                         for index in range(65))
        self.assert_refused_before_backend(self.blob + b"\n\n" + extra)

    def test_original_two_metadata_headers_are_required_without_crypto(self):
        lines = self.blob.splitlines()
        for index, replacement in ((0, b"format=untrusted-format"),
                                    (1, b"all_values=untrusted-content")):
            changed = lines.copy()
            changed[index] = replacement
            with self.subTest(index=index):
                self.assert_refused_before_backend(b"\n".join(changed) + b"\n")
        self.assert_refused_before_backend(b"\n" + self.blob)

    def test_fixed_source_read_is_bounded_and_has_no_caller_path(self):
        self.assertEqual(interop.VECTOR_PATH, VECTOR_FILE)
        with mock.patch.object(interop.os, "open", wraps=os.open) as opened, \
             mock.patch.object(interop.os, "read", wraps=os.read) as read, \
             mock.patch.object(interop.os, "close", wraps=os.close) as close:
            self.assertEqual(interop._read_source(), self.blob)
        opened.assert_called_once_with(VECTOR_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        descriptor = read.call_args.args[0]
        read.assert_called_once_with(descriptor, 512 * 1024 + 1)
        close.assert_called_once_with(descriptor)

    def test_source_file_refuses_symlinks_directories_fifo_and_oversize_without_reading(self):
        with tempfile.TemporaryDirectory(prefix="wobbegong-public-vector-test.") as directory:
            root = Path(directory)
            normal = root / "public.txt"
            normal.write_bytes(self.blob)
            symlink = root / "symlink"
            symlink.symlink_to(normal)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            oversized = root / "oversized"
            oversized.write_bytes(b"x" * (interop.MAX_SOURCE_BYTES + 1))
            for path in (symlink, root, fifo, oversized):
                with self.subTest(kind=path.name), mock.patch.object(interop, "VECTOR_PATH", path), \
                     mock.patch.object(interop.os, "read", side_effect=AssertionError("must not read")) as read, \
                     mock.patch.object(interop, "_load_backend") as backend, \
                     redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(interop.main([]), 2)
                read.assert_not_called()
                backend.assert_not_called()
                self.assertEqual(json.loads(output.getvalue()), {"ok": False, "error": "InteropRefused"})

    def test_short_or_changing_source_read_refuses_and_closes_owned_descriptor(self):
        initial = os.stat(VECTOR_FILE)
        changed = mock.Mock(st_size=initial.st_size, st_mtime_ns=initial.st_mtime_ns + 1,
                            st_ctime_ns=initial.st_ctime_ns)
        for observations, data in (([initial, initial], b"short"), ([initial, changed], self.blob)):
            with self.subTest(short=len(data) != len(self.blob)), \
                 mock.patch.object(interop.os, "fstat", side_effect=observations), \
                 mock.patch.object(interop.os, "read", return_value=data), \
                 mock.patch.object(interop.os, "close", wraps=os.close) as close, \
                 self.assertRaises(interop.CryptoInteropError):
                interop._read_source()
            close.assert_called_once()

    def test_real_backend_loader_reports_import_failure_without_optional_crypto_import(self):
        original_import = builtins.__import__
        for failure in (ImportError("untrusted backend path"), OSError("untrusted loader path")):
            imported = []

            def guarded_import(name, *args, **kwargs):
                if name == "cryptography":
                    imported.append(name)
                    raise failure
                return original_import(name, *args, **kwargs)

            with self.subTest(failure=type(failure).__name__), \
                 mock.patch.object(builtins, "__import__", side_effect=guarded_import), \
                 self.assertRaises(interop.CryptoBackendUnavailable) as error:
                interop.verify_vectors(self.blob)
            self.assertEqual(imported, ["cryptography"])
            self.assertEqual(str(error.exception), "identity crypto backend unavailable")

    def test_embedded_profile_changes_refuse_before_crypto(self):
        for target in ("genesis", "credential", "enroll", "grant", "revoke"):
            history = decoded(self.blob, HISTORY)
            node = (history[2] if target == "genesis" else history[2][5]
                    if target == "credential" else history[3][("enroll", "grant", "revoke").index(target)])
            node[1] = 3
            with self.subTest(target=target):
                self.assert_refused_before_backend(replace_bytes(self.blob, HISTORY, "segments", cbor(history)))

    def test_cli_arguments_refuse_without_source_read_or_crypto_and_do_not_echo(self):
        observed = []
        for arguments in (["--source", "/untrusted/private-state"], ["--seed", "20"],
                          ["--approve"], ["untrusted-command"]):
            with self.subTest(arguments=arguments), mock.patch.object(interop, "_read_source") as read, \
                 mock.patch.object(interop, "_load_backend") as backend, \
                 redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(interop.main(arguments), 2)
            read.assert_not_called()
            backend.assert_not_called()
            self.assertEqual(errors.getvalue(), "")
            self.assertNotIn("untrusted", output.getvalue())
            self.assertNotIn("private-state", output.getvalue())
            observed.append(json.loads(output.getvalue()))
        self.assertEqual(observed[0], {"ok": False, "error": "InteropRefused"})
        self.assertTrue(all(value == observed[0] for value in observed))

    def test_cli_bad_shape_and_unavailable_backend_have_distinct_failure_exits(self):
        reports = []
        for source, expected in ((b"untrusted malformed source", 2), (self.blob, 3)):
            with self.subTest(expected=expected), mock.patch.object(interop, "_read_source", return_value=source) as read, \
                 mock.patch.object(interop, "_load_backend", side_effect=interop.CryptoBackendUnavailable()) as backend, \
                 redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(interop.main([]), expected)
            read.assert_called_once_with()
            if expected == 2:
                backend.assert_not_called()
            else:
                backend.assert_called_once_with()
            self.assertEqual(errors.getvalue(), "")
            self.assertNotIn("untrusted", output.getvalue())
            reports.append(json.loads(output.getvalue()))
        self.assertEqual(reports, [{"ok": False, "error": "InteropRefused"},
                                  {"ok": False, "error": "BackendUnavailable"}])

    def test_cli_source_read_error_is_fixed_and_never_loads_crypto(self):
        with mock.patch.object(interop, "_read_source", side_effect=OSError("/untrusted/private-state")), \
             mock.patch.object(interop, "_load_backend") as backend, \
             redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(interop.main([]), 2)
        self.assertEqual(json.loads(output.getvalue()), {"ok": False, "error": "InteropRefused"})
        self.assertEqual(errors.getvalue(), "")
        backend.assert_not_called()

    def test_cli_success_emits_only_the_fixed_report_from_the_fixed_source(self):
        report = {"schema": REPORT_SCHEMA, "scope": REPORT_SCOPE,
                  "source_sha256": hashlib.sha256(self.blob).hexdigest(),
                  "cryptography_version": "synthetic-backend-version", "openssl_version": "OpenSSL synthetic",
                  "signature_cases": 6, "manifest_generations": 4, "rfc8032_controls": 1,
                  "signatures_verified": 6, "signatures_reproduced": 6,
                  "message_mutations_rejected": 1536, "signature_mutations_rejected": 384,
                  "key_mutations_rejected": 192, "extra_negative_controls": 30,
                  "production_enabled": False, "independent_review_complete": False}
        with mock.patch.object(interop, "_read_source", return_value=self.blob) as read, \
             mock.patch.object(interop, "verify_vectors", return_value=report) as verify, \
             mock.patch.object(interop, "_load_backend", side_effect=AssertionError("CLI projection test is not crypto")) as backend, \
             redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(interop.main([]), 0)
        self.assertEqual(json.loads(output.getvalue()), {"ok": True, **report})
        self.assertEqual(len(output.getvalue().splitlines()), 1)
        self.assertEqual(errors.getvalue(), "")
        read.assert_called_once_with()
        verify.assert_called_once_with(self.blob)
        backend.assert_not_called()


@unittest.skipUnless(os.environ.get("WOBBEGONG_RUN_CRYPTO_INTEROP_TESTS") == "1",
                     "requires explicit fixed-public-vector cryptographic opt-in")
class OpenSslIdentityCryptoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = VECTOR_FILE.read_bytes()
        # Missing optional dependencies are an error under explicit opt-in.
        # This positive control must finish before any negative crypto case.
        cls.report = interop.verify_vectors(cls.blob)

    def test_fixed_public_vectors_report_only_the_declared_cryptographic_checks(self):
        prepared = interop.prepare_vectors(self.blob)
        report = self.report
        self.assertEqual(set(report), {
            "schema", "scope", "source_sha256", "cryptography_version", "openssl_version",
            "signature_cases", "manifest_generations", "rfc8032_controls", "signatures_verified",
            "signatures_reproduced", "message_mutations_rejected", "signature_mutations_rejected",
            "key_mutations_rejected", "extra_negative_controls", "production_enabled",
            "independent_review_complete",
        })
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["scope"], REPORT_SCOPE)
        self.assertEqual(report["source_sha256"], hashlib.sha256(self.blob).hexdigest())
        self.assertIsInstance(report["cryptography_version"], str)
        self.assertTrue(report["cryptography_version"])
        self.assertTrue(report["openssl_version"].startswith("OpenSSL "))
        for name, expected in {
            "signature_cases": 6, "manifest_generations": 4, "rfc8032_controls": 1,
            "signatures_verified": 6, "signatures_reproduced": 6,
            "message_mutations_rejected": sum(len(case.message) for case in prepared.signatures),
            "signature_mutations_rejected": 384, "key_mutations_rejected": 192,
            "extra_negative_controls": 30,
        }.items():
            self.assertIs(type(report[name]), int)
            self.assertEqual(report[name], expected)
        self.assertIs(report["production_enabled"], False)
        self.assertIs(report["independent_review_complete"], False)

    def test_structurally_admitted_changed_history_signatures_fail_crypto(self):
        for index in (1, 2):
            with self.subTest(transition=index):
                history = decoded(self.blob, HISTORY)
                history[3][index][8] = flip(history[3][index][8])
                mutation = replace_bytes(self.blob, HISTORY, "segments", cbor(history))
                self.assertEqual(wire.validate_bytes(cbor(history), 18), [])
                self.assertEqual(len(interop.prepare_vectors(mutation).signatures), 6)
                with self.assertRaises(interop.CryptoInteropError) as error:
                    interop.verify_vectors(mutation)
                self.assertIs(type(error.exception), interop.CryptoInteropError)
                self.assertEqual(str(error.exception), "identity crypto interoperability refused")

    def test_noncanonical_s_can_prepare_but_cannot_pass_crypto(self):
        history = decoded(self.blob, HISTORY)
        original = history[3][1][8]
        order = (1 << 252) + 27742317777372353535851937790883648493
        noncanonical = int.from_bytes(original[32:], "little") + order
        history[3][1][8] = original[:32] + noncanonical.to_bytes(32, "little")
        mutation = replace_bytes(self.blob, HISTORY, "segments", cbor(history))
        self.assertEqual(wire.validate_bytes(cbor(history), 18), [])
        self.assertEqual(len(interop.prepare_vectors(mutation).signatures), 6)
        with self.assertRaises(interop.CryptoInteropError) as error:
            interop.verify_vectors(mutation)
        self.assertIs(type(error.exception), interop.CryptoInteropError)


if __name__ == "__main__":
    unittest.main()
