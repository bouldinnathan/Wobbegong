import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from prepare import SOURCE, prepare


class Controls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wbg-engine-overlay-', dir=SCRATCH)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.recipe = self.root / 'recipe'
        shutil.copytree(Path(__file__).parent, self.recipe,
                        ignore=shutil.ignore_patterns('__pycache__'))
        self.source = self.root / 'source'
        self.file = self.source / SOURCE
        self.file.parent.mkdir(parents=True)
        self.file.write_bytes(ORIGINAL)
        self.output = self.root / 'output'

    def manifest(self, **changes):
        p = self.recipe / 'manifest.json'
        value = json.loads(p.read_text())
        value.update(changes)
        p.write_text(json.dumps(value))

    def run_prepare(self):
        return prepare(self.source, self.output, self.recipe)

    def test_exact_overlay_leaves_source_unchanged(self):
        result = self.run_prepare()
        self.assertTrue(result['prepared'])
        self.assertFalse(result['production_accepted'])
        self.assertEqual(self.file.read_bytes(), ORIGINAL)
        self.assertEqual(hashlib.sha256((self.output / 'overlay' / SOURCE).read_bytes()).hexdigest(), result['output_sha256'])

    def test_source_drift_refused(self):
        self.file.write_bytes(ORIGINAL + b'\n')
        with self.assertRaisesRegex(ValueError, 'source digest'):
            self.run_prepare()
        self.assertFalse(self.output.exists())

    def test_patch_drift_refused(self):
        with (self.recipe / 'offsets.patch').open('ab') as stream:
            stream.write(b'\n')
        with self.assertRaisesRegex(ValueError, 'patch digest'):
            self.run_prepare()

    def test_retargeted_patch_refused_even_with_new_hash(self):
        p = self.recipe / 'offsets.patch'
        p.write_text(p.read_text().replace('a/' + SOURCE, 'a/../../outside'))
        self.manifest(patch_sha256=hashlib.sha256(p.read_bytes()).hexdigest())
        with self.assertRaisesRegex(ValueError, 'patch target'):
            self.run_prepare()
        self.assertFalse(self.output.exists())

    def test_wrong_manifest_scope_refused(self):
        self.manifest(source_path='outside')
        with self.assertRaisesRegex(ValueError, 'manifest scope'):
            self.run_prepare()

    def test_source_symlink_refused(self):
        elsewhere = self.root / 'elsewhere'
        self.file.rename(elsewhere)
        self.file.symlink_to(elsewhere)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.run_prepare()

    def test_existing_output_preserved(self):
        self.output.mkdir()
        keep = self.output / 'keep'
        keep.write_text('keep')
        with self.assertRaisesRegex(ValueError, 'output must be new'):
            self.run_prepare()
        self.assertEqual(keep.read_text(), 'keep')

    def test_wrong_output_digest_refused(self):
        self.manifest(output_sha256='0' * 64)
        with self.assertRaisesRegex(ValueError, 'overlay mismatch'):
            self.run_prepare()
        self.assertFalse((self.output / 'prepare-result.json').exists())
        self.assertEqual(self.file.read_bytes(), ORIGINAL)

    def test_license_drift_refused(self):
        (self.recipe / 'LICENSE.flutter').write_text('changed')
        with self.assertRaisesRegex(ValueError, 'license digest'):
            self.run_prepare()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-file', required=True, type=Path)
    parser.add_argument('--scratch-root', required=True, type=Path)
    args = parser.parse_args()
    ORIGINAL = args.source_file.read_bytes()
    SCRATCH = args.scratch_root
    unittest.main(argv=['test_prepare.py'])
