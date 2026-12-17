"""Public-fixture recovery signature/projection admission and backend regressions."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import verify_device_bound_recovery_crypto as crypto

class RecoveryCryptoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = crypto.VECTOR_PATH.read_bytes()

    def replace_field(self, index, field, change):
        text = self.blob.decode('ascii')
        marker = 'vector=' + crypto.IDS[index] + '\n'
        before, tail = text.split(marker, 1)
        block, sep, after = tail.partition('\n\n')
        lines = block.splitlines()
        matches = [n for n, line in enumerate(lines) if line.startswith(field + '=')]
        self.assertEqual(len(matches), 1)
        n = matches[0]
        lines[n] = field + '=' + change(lines[n].split('=', 1)[1])
        return (before + marker + '\n'.join(lines) + sep + after).encode('ascii')

    def test_fixed_projection_and_scope(self):
        prepared = crypto.prepare_vectors(self.blob)
        self.assertEqual([x.seed for x in prepared.signatures], [30, 20])
        self.assertEqual([len(x.message) for x in prepared.signatures], [425, 254])
        self.assertEqual((len(prepared.info), len(prepared.aad)), (241, 233))
        self.assertNotIn('offer', repr(prepared))

    def test_bounds_types_and_duplicates_refuse_before_backend(self):
        cases = [b'', b'x' * (crypto.MAX_SOURCE_BYTES + 1), bytearray(self.blob),
                 self.blob + self.blob, self.blob.replace(b'expect=accept', b'expect=accept\nexpect=accept', 1),
                 self.blob.replace(b'schema=recovery-offer-v1', b'schema=unknown', 1),
                 self.blob.replace(b'expect=accept', b'expect=reject:fixture', 1),
                 self.blob.replace(b'vector=DBR-OFFER-POSITIVE-001', b'vector=OTHER', 1),
                 self.blob + b'\xff']
        with mock.patch.object(crypto.identity, '_load_backend') as backend:
            for value in cases:
                with self.subTest(case=cases.index(value)):
                    with self.assertRaises(crypto.CryptoInteropError):crypto.verify_vectors(value)
            backend.assert_not_called()

    def test_each_declared_projection_and_digest_must_match_reconstruction(self):
        for index, field in ((0, 'signature_preimage'), (2, 'source_preimage'),
                             (2, 'payload_sha256'), (3, 'hpke_info'), (3, 'hpke_aad')):
            def changed(value):
                data = bytearray(crypto._hex(value)); data[-1] ^= 1
                return 'HEX(' + data.hex() + ')'
            with self.subTest(field=field):
                with self.assertRaises(crypto.CryptoInteropError):
                    crypto.prepare_vectors(self.replace_field(index, field, changed))

    def test_all_structural_vectors_reject_truncation_and_trailing_data(self):
        for index in range(4):
            for change in (lambda value: 'HEX(' + crypto._hex(value)[:-1].hex() + ')',
                           lambda value: 'HEX(' + (crypto._hex(value) + b'\0').hex() + ')'):
                with self.subTest(vector=index):
                    with self.assertRaises(crypto.CryptoInteropError):
                        crypto.prepare_vectors(self.replace_field(index, 'segments', change))

    def test_canonical_field_mutation_cannot_reuse_signed_context(self):
        # Claim/header and author fields are genuine encoded bytes, not metadata-only changes.
        for index, key in ((1, 2), (2, 5), (3, 8)):
            def changed(value):
                data = crypto._hex(value)
                node = crypto.wire.decode_canonical(data).value[key]
                output = bytearray(data); output[node.end - 1] ^= 1
                return 'HEX(' + output.hex() + ')'
            with self.subTest(vector=index, key=key):
                with self.assertRaises(crypto.CryptoInteropError):
                    crypto.prepare_vectors(self.replace_field(index, 'segments', changed))

    def test_backend_missing_and_wrong_reproduction_are_refused(self):
        with mock.patch.object(crypto.identity, '_load_backend', side_effect=crypto.CryptoBackendUnavailable):
            with self.assertRaises(crypto.CryptoBackendUnavailable):crypto.verify_vectors(self.blob)
        backend = mock.Mock()
        backend.verify.return_value = True
        backend.reproduce.return_value = (b'wrong', b'wrong')
        with mock.patch.object(crypto.identity, '_load_backend', return_value=backend):
            with self.assertRaises(crypto.CryptoInteropError):crypto.verify_vectors(self.blob)

    def test_accepting_negative_mutation_is_not_a_success(self):
        prepared = crypto.prepare_vectors(self.blob)
        backend = mock.Mock()
        backend.verify.return_value = True
        backend.reproduce.return_value = (prepared.signatures[0].public, prepared.signatures[0].signature)
        with mock.patch.object(crypto.identity, '_load_backend', return_value=backend):
            with self.assertRaises(crypto.CryptoInteropError):crypto.verify_vectors(self.blob)
        self.assertEqual(backend.verify.call_count, 2)

    def test_reader_rejects_symlink_directory_and_oversize(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); source = root / 'source'; source.write_bytes(self.blob)
            alias = root / 'alias'; alias.symlink_to(source)
            for path in (alias, root):
                with mock.patch.object(crypto, 'VECTOR_PATH', path):
                    with self.assertRaises((OSError, crypto.CryptoInteropError)):crypto._read_source()
            source.write_bytes(b'x' * (crypto.MAX_SOURCE_BYTES + 1))
            with mock.patch.object(crypto, 'VECTOR_PATH', source):
                with self.assertRaises(crypto.CryptoInteropError):crypto._read_source()

    def test_cli_refusal_is_fixed_and_rejects_arguments_before_io(self):
        for arguments, error, code in ((['unexpected'], None, 2), ([], crypto.CryptoBackendUnavailable(), 3),
                                      ([], RuntimeError('must never appear'), 2)):
            output = io.StringIO()
            with mock.patch.object(crypto, '_read_source', side_effect=error) as reader, redirect_stdout(output):
                self.assertEqual(crypto.main(arguments), code)
            result = json.loads(output.getvalue())
            self.assertEqual(set(result), {'ok', 'error'})
            self.assertFalse(result['ok'])
            self.assertNotIn('must never appear', output.getvalue())
            if arguments:reader.assert_not_called()

@unittest.skipUnless(os.environ.get('WOBBEGONG_RUN_CRYPTO_INTEROP_TESTS') == '1',
                     'explicit public-fixture OpenSSL backend test')
class RecoveryNativeCryptoTests(unittest.TestCase):
    def test_actual_backend_reproduces_signatures_and_refuses_all_mutations(self):
        report = crypto.verify_vectors(crypto.VECTOR_PATH.read_bytes())
        self.assertEqual(report['signatures_verified'], 2)
        self.assertEqual(report['signatures_reproduced'], 2)
        self.assertEqual(report['message_mutations_rejected'], 679)
        self.assertEqual(report['signature_mutations_rejected'], 128)
        self.assertEqual(report['key_mutations_rejected'], 64)
        self.assertEqual(report['wrong_role_controls'], 2)
        for field in ('hpke_exchange_verified', 'nested_dm_verified', 'arbitrary_history_authority_verified',
                      'production_enabled', 'independent_review_complete'):
            self.assertFalse(report[field])
