import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from prepare import prepare


class RecipeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.recipe = self.root / 'recipe'
        self.recipe.mkdir()
        self.output = self.root / 'output'
        self.archive = self.root / 'original.tar'
        self.write_archive()
        patch = b'--- a/value\n+++ b/value\n@@ -1 +1 @@\n-old\n+new\n'
        (self.recipe / 'at-spi2-core.patch').write_bytes(patch)
        self.manifest = {
            'schema': 1, 'package': 'at-spi2-core', 'scope': 'test fixture',
            'archives': [{'filename': 'original.tar', 'prefix': 'source',
                          'sha256': self.hash(self.archive.read_bytes())}],
            'before': {'value': self.hash(b'old\n')},
            'after': {'value': self.hash(b'new\n')},
            'modes': {'value': 0o644},
            'patch': {'filename': 'at-spi2-core.patch', 'sha256': self.hash(patch)},
        }
        self.save_manifest()

    @staticmethod
    def hash(data):
        return hashlib.sha256(data).hexdigest()

    def write_archive(self, name='source/value', symlink=False):
        with tarfile.open(self.archive, 'w') as archive:
            info = tarfile.TarInfo(name)
            info.mode = 0o644
            if symlink:
                info.type = tarfile.SYMTYPE
                info.linkname = '../../outside'
                archive.addfile(info)
            else:
                info.size = 4
                archive.addfile(info, io.BytesIO(b'old\n'))

    def save_manifest(self):
        (self.recipe / 'at-spi2-core.json').write_text(json.dumps(self.manifest))

    def run_recipe(self):
        return prepare('at-spi2-core', self.root, self.output, self.recipe)

    def test_exact_reconstruction(self):
        result = self.run_recipe()
        self.assertTrue(result['prepared'])
        self.assertFalse(result['production_accepted'])
        self.assertEqual((self.output / 'source/value').read_bytes(), b'new\n')

    def test_archive_corruption_refused_before_output(self):
        with self.archive.open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaisesRegex(ValueError, 'archive digest'):
            self.run_recipe()
        self.assertFalse(self.output.exists())

    def test_patch_corruption_refused_before_output(self):
        (self.recipe / 'at-spi2-core.patch').write_text('changed')
        with self.assertRaisesRegex(ValueError, 'patch digest'):
            self.run_recipe()
        self.assertFalse(self.output.exists())

    def test_existing_output_preserved(self):
        self.output.mkdir()
        marker = self.output / 'keep'
        marker.write_text('owned')
        with self.assertRaisesRegex(ValueError, 'must not exist'):
            self.run_recipe()
        self.assertEqual(marker.read_text(), 'owned')

    def test_traversal_refused_even_when_archive_hash_matches(self):
        self.write_archive('source/../../outside')
        self.manifest['archives'][0]['sha256'] = self.hash(self.archive.read_bytes())
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, 'unsafe source path'):
            self.run_recipe()
        self.assertFalse((self.root / 'outside').exists())

    def test_symlink_refused_even_when_archive_hash_matches(self):
        self.write_archive(symlink=True)
        self.manifest['archives'][0]['sha256'] = self.hash(self.archive.read_bytes())
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, 'special archive member'):
            self.run_recipe()

    def test_member_corruption_with_matching_archive_digest(self):
        self.manifest['before']['value'] = self.hash(b'foreign\n')
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, 'member digest'):
            self.run_recipe()

    def test_missing_source_refused(self):
        self.manifest['before']['missing'] = self.hash(b'absent')
        self.manifest['modes']['missing'] = 0o644
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, 'incomplete pristine'):
            self.run_recipe()

    def test_wrong_final_pin_refused(self):
        self.manifest['after']['value'] = self.hash(b'foreign')
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, 'candidate source'):
            self.run_recipe()

    def test_wrong_mode_refused(self):
        self.manifest['modes']['value'] = 0o755
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, 'archive mode'):
            self.run_recipe()

    def test_output_symlink_preserved(self):
        self.output.symlink_to(self.recipe, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'must not exist'):
            self.run_recipe()
        self.assertTrue(self.output.is_symlink())


if __name__ == '__main__':
    unittest.main()
