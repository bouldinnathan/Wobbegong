import unittest

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gtk_send_stage_diagnostics import fixed_send_stage_samples


class SendStageSamples(unittest.TestCase):
    def test_all_fixed_states_and_sampling_points(self):
        for stage in ('absent', 'draining', 'committing', 'recorded'):
            for point in ('entry', 'after-take', 'before-poll', 'after-poll'):
                with self.subTest(stage=stage, point=point):
                    row = f'native-send-stage={stage};sample={point}\n'.encode()
                    self.assertEqual(fixed_send_stage_samples(row), [{'stage': stage, 'sample': point}])

    def test_rejects_ambiguous_or_private_values(self):
        for row in (b'native-send-stage=private;sample=entry',
                    b'native-send-stage=draining;sample=private',
                    b'prefix native-send-stage=draining;sample=entry',
                    b'native-send-stage=draining;sample=entry;private=data',
                    b'native-send-stage=draining;sample=entry\rprivate',
                    b'native-send-stage=draining;sample=entry;sample=entry',
                    b'native-send-stage=\xff;sample=entry'):
            with self.subTest(row=row):
                self.assertEqual(fixed_send_stage_samples(row), [])

    def test_bounds_and_whole_capture_refusal(self):
        row = b'native-send-stage=committing;sample=after-poll\n'
        self.assertEqual(len(fixed_send_stage_samples(row * 4)), 4)
        self.assertEqual(fixed_send_stage_samples(row * 5), [])
        self.assertEqual(fixed_send_stage_samples(row + b'native-send-stage=bad'), [])
        self.assertEqual(fixed_send_stage_samples(b'x' * (4 * 1024 * 1024 + 1)), [])
        self.assertEqual(fixed_send_stage_samples('not bytes'), [])

    def test_unrelated_content_is_not_retained(self):
        row = b'private unrelated data\nnative-send-stage=recorded;sample=after-poll\r\n'
        self.assertEqual(fixed_send_stage_samples(row), [{'stage': 'recorded', 'sample': 'after-poll'}])

    def test_exact_libtest_framing(self):
        prefix = (b'test integration_evidence::native_authentication_attempts::peer::'
                  b'encrypted::client_tests::credential_composition::'
                  b'native_counter_and_credentials_in_owned_namespace ... ')
        row = b'native-send-stage=draining;sample=before-poll\n'
        self.assertEqual(fixed_send_stage_samples(prefix + row),
                         [{'stage': 'draining', 'sample': 'before-poll'}])
        self.assertEqual(fixed_send_stage_samples(prefix.replace(b'native_counter', b'foreign_counter') + row), [])
        self.assertEqual(fixed_send_stage_samples(prefix + prefix + row), [])


if __name__ == '__main__':
    unittest.main()
