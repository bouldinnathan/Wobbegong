"""Fixed public device-bound fixtures: admission is not cryptographic acceptance."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import verify_device_bound_identity_crypto as interop
from scripts.test_secure_identity_crypto import cbor, field_bytes, plain, replace_bytes, replace_field


SOURCE = interop.VECTOR_PATH.read_bytes()
INITIAL, ENROLL, GRANT, REVOKE, HISTORY = interop.VECTOR_IDS


def decoded(blob, name):
    return plain(interop.wire.decode_canonical(field_bytes(blob, name, "segments")))


def transition_mutation(blob, index, change):
    """Change standalone and nested copies, preserving unrelated fixture bytes."""
    history = decoded(blob, HISTORY)
    transition = history[3][index]
    change(transition)
    name = (ENROLL, GRANT, REVOKE)[index]
    blob = replace_bytes(blob, name, "segments", cbor(transition))
    blob = replace_bytes(blob, HISTORY, "segments", cbor(history))
    if index == 0:
        before = field_bytes(blob, ENROLL, "author_preimage")
        blob = replace_bytes(blob, ENROLL, "author_preimage", before[:-64] + transition[8])
    return blob


def flipped(value):
    return bytes([value[0] ^ 1]) + value[1:]


class PreparationTests(unittest.TestCase):
    def refused_before_backend(self, blob):
        with mock.patch.object(interop, "_load_backend") as backend:
            with self.assertRaisesRegex(interop.CryptoInteropError,
                                        "^device-bound identity crypto interoperability refused$"):
                interop.verify_vectors(blob)
        backend.assert_not_called()

    def test_nine_exact_roles_and_current_author_change(self):
        prepared = interop.prepare_vectors(SOURCE)
        self.assertEqual([case.label for case in prepared.signatures], [
            "credential-07", "credential-08", "genesis", "enroll-recovery", "enroll-author",
            "grant-recovery", "grant-author", "revoke-recovery", "revoke-author"])
        self.assertEqual([case.seed for case in prepared.signatures], [20, 30, 1, 2, 20, 2, 20, 2, 30])
        self.assertEqual(prepared.signatures[4].public, prepared.signatures[0].public)
        self.assertEqual(prepared.signatures[6].public, prepared.signatures[0].public)
        self.assertEqual(prepared.signatures[8].public, prepared.signatures[1].public)
        self.assertEqual(prepared.source_sha256, hashlib.sha256(SOURCE).hexdigest())
        for value in (repr(prepared), repr(prepared.signatures[0])):
            self.assertNotIn("message=", value)
            self.assertNotIn("signature=", value)
            self.assertNotIn("seed=", value)

    def test_both_statements_include_exact_context_and_chained_recovery_proof(self):
        prepared = interop.prepare_vectors(SOURCE)
        for index in (3, 5, 7):
            recovery, author = prepared.signatures[index:index + 2]
            self.assertTrue(recovery.message.startswith(interop.RECOVERY_DOMAIN + b"\0\x19\0\x06"))
            self.assertEqual(author.message, interop.AUTHOR_DOMAIN
                             + recovery.message[len(interop.RECOVERY_DOMAIN):] + recovery.signature)
        self.assertEqual(prepared.signatures[3].message, field_bytes(SOURCE, ENROLL, "recovery_preimage"))
        self.assertEqual(prepared.signatures[4].message, field_bytes(SOURCE, ENROLL, "author_preimage"))

    def test_all_four_manifest_hashes_bind_the_published_history(self):
        manifests = interop.prepare_vectors(SOURCE).manifest_preimages
        history = decoded(SOURCE, HISTORY)
        expected = [history[3][index][4] for index in range(3)] + [history[5]]
        self.assertEqual([hashlib.sha256(value).digest() for value in manifests], expected)
        self.assertEqual(expected[0], decoded(SOURCE, INITIAL)[5])
        self.assertEqual(len(manifests), 4)

    def test_every_record_missing_duplicated_or_reordered_refuses(self):
        blocks = [next(block for block in SOURCE.split(b"\n\n")
                       if block.startswith(b"vector=" + name.encode() + b"\n"))
                  for name in interop.VECTOR_IDS]
        for block in blocks:
            with self.subTest(record=block[:40]):
                self.refused_before_backend(SOURCE.replace(block, b"", 1))
                self.refused_before_backend(SOURCE + b"\n\n" + block)
        self.refused_before_backend(b"\n\n".join(blocks[::-1]))

    def test_wrong_fields_schema_expectation_and_preimages_refuse(self):
        for name in interop.VECTOR_IDS:
            for field, value in (("schema", "identity-history-v1"), ("expect", "approve"),
                                 ("segments", None)):
                with self.subTest(name=name, field=field):
                    self.refused_before_backend(replace_field(SOURCE, name, field, value))
        for field in ("recovery_preimage", "author_preimage"):
            self.refused_before_backend(replace_bytes(SOURCE, ENROLL, field,
                                                     flipped(field_bytes(SOURCE, ENROLL, field))))
        self.refused_before_backend(SOURCE + b"\nunknown=private-value\n")

    def test_input_type_size_line_hex_and_duplicate_field_bounds(self):
        for value in (None, "private-value", bytearray(SOURCE), b"", b"\xff", b"x" * 65537,
                      SOURCE + b"\n" * 129, SOURCE + b"\n#" + b"x" * 9000,
                      b"vector=unknown\nschema=unknown\n"):
            with self.subTest(kind=type(value).__name__):
                self.refused_before_backend(value)
        for value in ("HEX(00", "HEX(AB)", "REF(DB-ENROLL-001)", "HEX(" + "00" * 4097 + ")"):
            self.refused_before_backend(replace_field(SOURCE, ENROLL, "segments", value))
        self.refused_before_backend(SOURCE.replace(b"schema=device-transition-v3",
                                                   b"schema=device-transition-v3\nschema=device-transition-v3", 1))

    def test_noncanonical_profile_generation_root_and_predecessor_refuse(self):
        for field, value in ((0, 17), (1, 4), (2, b"x" * 32), (3, 2), (4, b"x" * 32), (5, 3)):
            with self.subTest(field=field):
                self.refused_before_backend(transition_mutation(SOURCE, 0, lambda t: t.__setitem__(field, value)))
        raw = field_bytes(SOURCE, ENROLL, "segments")
        self.refused_before_backend(replace_bytes(SOURCE, ENROLL, "segments", raw + b"\0"))

    def test_embedded_copy_and_initial_or_final_hash_mismatch_refuse(self):
        self.refused_before_backend(replace_bytes(SOURCE, ENROLL, "segments",
                                                  field_bytes(SOURCE, GRANT, "segments")))
        for name in (INITIAL, HISTORY):
            value = decoded(SOURCE, name)
            value[5] = flipped(value[5])
            self.refused_before_backend(replace_bytes(SOURCE, name, "segments", cbor(value)))

    def test_exact_author_and_grant_action_are_not_general_policy_admission(self):
        for index in range(3):
            self.refused_before_backend(transition_mutation(
                SOURCE, index, lambda t: t.__setitem__(6, b"x" * 32)))
        self.refused_before_backend(transition_mutation(SOURCE, 1, lambda t: t[7].__setitem__(2, 0)))

    def test_both_credentials_auxiliary_roles_are_pinned_before_crypto(self):
        for field in (5, 6):
            blob = transition_mutation(SOURCE, 0, lambda t: t[7][1].__setitem__(field, b"x" * 32))
            self.assertFalse(interop.wire.validate_bytes(field_bytes(blob, HISTORY, "segments"), 26))
            self.refused_before_backend(blob)
            blob = SOURCE
            for name in (INITIAL, HISTORY):
                value = decoded(blob, name)
                value[2][5][field] = b"x" * 32
                blob = replace_bytes(blob, name, "segments", cbor(value))
            self.assertFalse(interop.wire.validate_bytes(field_bytes(blob, HISTORY, "segments"), 26))
            self.refused_before_backend(blob)

    def test_signature_changes_can_prepare_but_are_not_authentication(self):
        for index in range(3):
            for field in (8, 9):
                blob = transition_mutation(SOURCE, index, lambda t: t.__setitem__(field, flipped(t[field])))
                prepared = interop.prepare_vectors(blob)
                self.assertEqual(len(prepared.signatures), 9)
                with mock.patch.object(interop, "_load_backend", side_effect=interop.CryptoBackendUnavailable()) as backend:
                    with self.assertRaises(interop.CryptoBackendUnavailable):
                        interop.verify_vectors(blob)
                backend.assert_called_once_with()


class CliAndBackendTests(unittest.TestCase):
    def test_arguments_fail_before_source_or_backend_without_echo(self):
        with mock.patch.object(interop, "_read_source") as source, \
             mock.patch.object(interop, "_load_backend") as backend, \
             redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error:
            self.assertEqual(interop.main(["--source", "/private-value"]), 2)
        source.assert_not_called()
        backend.assert_not_called()
        self.assertEqual(json.loads(output.getvalue()), {"ok": False, "error": "InteropRefused"})
        self.assertEqual(error.getvalue(), "")

    def test_backend_missing_unexpected_failure_and_bad_source_have_fixed_outputs(self):
        for blob, failure, code, label in (
                (SOURCE, interop.CryptoBackendUnavailable(), 3, "BackendUnavailable"),
                (SOURCE, RuntimeError("private-value"), 2, "InteropRefused"),
                (b"invalid", RuntimeError("private-value"), 2, "InteropRefused")):
            with mock.patch.object(interop, "_read_source", return_value=blob), \
                 mock.patch.object(interop, "_load_backend", side_effect=failure), \
                 redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error:
                self.assertEqual(interop.main([]), code)
            self.assertEqual(json.loads(output.getvalue()), {"ok": False, "error": label})
            self.assertEqual(error.getvalue(), "")

    def test_backend_rejecting_known_answer_or_accepting_everything_refuses(self):
        for result in (False, True):
            backend = mock.Mock()
            backend.reproduce.return_value = (b"wrong", b"wrong")
            backend.verify.return_value = result
            with mock.patch.object(interop, "_load_backend", return_value=backend):
                with self.assertRaises(interop.CryptoInteropError):
                    interop.verify_vectors(SOURCE)

    def test_regular_source_and_symlink_directory_fifo_and_oversize_refusal(self):
        with tempfile.TemporaryDirectory(prefix="wobbegong-db-crypto-test-") as temporary:
            root = Path(temporary)
            good = root / "public-vectors"
            good.write_bytes(SOURCE)
            link = root / "link"
            link.symlink_to(good)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            large = root / "oversize"
            large.write_bytes(b"x" * (interop.MAX_SOURCE_BYTES + 1))
            with mock.patch.object(interop, "VECTOR_PATH", good):
                self.assertEqual(interop._read_source(), SOURCE)
            for path in (link, root, fifo, large):
                with self.subTest(kind=path.name), mock.patch.object(interop, "VECTOR_PATH", path), \
                     self.assertRaises((OSError, interop.CryptoInteropError)):
                    interop._read_source()

    def test_short_changing_and_failed_reads_close_the_opened_descriptor(self):
        before = SimpleNamespace(st_mode=0o100600, st_size=len(SOURCE), st_mtime_ns=1, st_ctime_ns=2)
        after = SimpleNamespace(st_mode=0o100600, st_size=len(SOURCE), st_mtime_ns=2, st_ctime_ns=2)
        for stats, data, failure in (([before, before], b"short", None),
                                     ([before, after], SOURCE, None),
                                     ([before], None, OSError("private-value"))):
            with mock.patch.object(interop.os, "open", return_value=123) as opened, \
                 mock.patch.object(interop.os, "fstat", side_effect=stats), \
                 mock.patch.object(interop.os, "read", return_value=data, side_effect=failure), \
                 mock.patch.object(interop.os, "close") as closed, \
                 self.assertRaises((OSError, interop.CryptoInteropError)):
                interop._read_source()
            closed.assert_called_once_with(123)
            self.assertTrue(opened.call_args.args[1] & os.O_NOFOLLOW)
            self.assertTrue(opened.call_args.args[1] & os.O_NONBLOCK)


@unittest.skipUnless(os.environ.get("WOBBEGONG_RUN_CRYPTO_INTEROP_TESTS") == "1",
                     "explicit prepared cryptography backend required")
class ActualCryptoTests(unittest.TestCase):
    def test_exact_report_counts_and_nonproduction_flags(self):
        report = interop.verify_vectors(SOURCE)
        for field, expected in {"signature_cases": 9, "signatures_verified": 9,
                                "signatures_reproduced": 9, "manifest_generations": 4,
                                "auxiliary_role_keys_reproduced": 4, "rfc8032_controls": 1,
                                "message_mutations_rejected": 2568, "signature_mutations_rejected": 576,
                                "key_mutations_rejected": 288, "extra_negative_controls": 45,
                                "dual_proof_controls": 18}.items():
            self.assertEqual(report[field], expected)
        self.assertFalse(report["production_enabled"])
        self.assertFalse(report["independent_review_complete"])

    def test_consistent_changed_and_swapped_transition_proofs_reach_crypto_and_refuse(self):
        for index in range(3):
            for field in (8, 9):
                blob = transition_mutation(SOURCE, index, lambda t: t.__setitem__(field, flipped(t[field])))
                interop.prepare_vectors(blob)
                with self.assertRaises(interop.CryptoInteropError):
                    interop.verify_vectors(blob)
            def swap(t):
                t[8], t[9] = t[9], t[8]
            blob = transition_mutation(SOURCE, index, swap)
            interop.prepare_vectors(blob)
            with self.assertRaises(interop.CryptoInteropError):
                interop.verify_vectors(blob)

    def test_backend_must_reproduce_auxiliary_keys_and_reject_forged_proofs(self):
        actual = interop._load_backend()
        for kind in ("auxiliary", "always-accept"):
            backend = mock.Mock(wraps=actual)
            if kind == "auxiliary":
                def derive(seed, message):
                    result = actual.reproduce(seed, message)
                    return (b"wrong", result[1]) if seed == bytes([22]) * 32 else result
                backend.reproduce.side_effect = derive
            else:
                backend.verify.return_value = True
            with mock.patch.object(interop, "_load_backend", return_value=backend), \
                 self.assertRaises(interop.CryptoInteropError):
                interop.verify_vectors(SOURCE)


if __name__ == "__main__":
    unittest.main()
