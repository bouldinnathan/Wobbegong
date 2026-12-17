import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('portal_backend_build', HERE / 'build.py')
recipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recipe)


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wbg-backend-recipe-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inputs = self.root / 'recipe'
        self.inputs.mkdir()
        self.archive = self.root / 'source.tar.gz'
        self.output = self.root / 'stage'
        self.write_archive([('fixture/file.c', b'old\n', tarfile.REGTYPE)])
        (self.inputs / 'creator-lifetime.patch').write_text('--- a/file.c\n+++ b/file.c\n@@ -1 +1 @@\n-old\n+new\n')
        (self.inputs / 'UPSTREAM-LICENSE').write_text('fixture notice\n')
        (self.inputs / 'build.py').write_bytes((HERE / 'build.py').read_bytes())
        self.manifest = {
            'schema': 1, 'archive': {'sha256': recipe.digest(self.archive), 'prefix': 'fixture'},
            'patch_sha256': recipe.digest(self.inputs / 'creator-lifetime.patch'),
            'upstream_license_sha256': recipe.digest(self.inputs / 'UPSTREAM-LICENSE'),
            'before': {'file.c': hashlib.sha256(b'old\n').hexdigest()},
            'after': {'file.c': hashlib.sha256(b'new\n').hexdigest()},
            'changed_paths': ['file.c'], 'scope': 'test fixture',
        }
        self.write_manifest()

    def write_archive(self, entries):
        with tarfile.open(self.archive, 'w:gz') as bundle:
            for name, body, kind in entries:
                info = tarfile.TarInfo(name)
                info.type = kind
                info.size = len(body) if kind == tarfile.REGTYPE else 0
                if kind == tarfile.SYMTYPE:
                    info.linkname = '/outside'
                bundle.addfile(info, io.BytesIO(body) if info.size else None)

    def write_manifest(self):
        (self.inputs / 'source-manifest.json').write_text(json.dumps(self.manifest))

    def prepare(self):
        return recipe.prepare(self.archive, self.output, self.inputs)

    def test_pinned_transform_and_notice_are_retained(self):
        source, receipt = self.prepare()
        self.assertEqual(recipe.tree_pins(source), self.manifest['after'])
        self.assertTrue(receipt['prepared'])
        self.assertEqual((self.output / 'UPSTREAM-LICENSE').read_bytes(),
                         (self.inputs / 'UPSTREAM-LICENSE').read_bytes())

    def test_changed_archive_patch_and_notice_refused_before_staging(self):
        for path in [self.archive, self.inputs / 'creator-lifetime.patch', self.inputs / 'UPSTREAM-LICENSE']:
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b'changed')
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertFalse(self.output.exists())
                path.write_bytes(original)

    def test_existing_output_is_preserved(self):
        self.output.mkdir()
        sentinel = self.output / 'sentinel'
        sentinel.write_text('keep')
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(sentinel.read_text(), 'keep')
        self.assertEqual(list(self.output.iterdir()), [sentinel])

    def test_companion_patch_name_and_receipt(self):
        (self.inputs / 'creator-lifetime.patch').rename(self.inputs / 'pending-mix.patch')
        self.manifest['patch_file'] = 'pending-mix.patch'
        self.write_manifest()
        source, receipt = self.prepare()
        self.assertEqual(recipe.tree_pins(source), self.manifest['after'])
        self.assertEqual(receipt['recipe_files']['pending-mix.patch'], self.manifest['patch_sha256'])
        self.assertTrue((self.output / 'pending-mix.patch').is_file())

    def test_patch_filename_escape_refused_before_staging(self):
        for name in ['../pending.patch', '/tmp/pending.patch', '.', '..', '', None]:
            with self.subTest(name=name):
                self.manifest['patch_file'] = name
                self.write_manifest()
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertFalse(self.output.exists())

    def test_archive_escape_link_duplicate_and_extra_entries_refused(self):
        for extra in [('../escape', b'bad', tarfile.REGTYPE),
                      ('fixture/link', b'', tarfile.SYMTYPE),
                      ('fixture/file.c', b'old\n', tarfile.REGTYPE),
                      ('fixture/extra', b'bad', tarfile.REGTYPE)]:
            with self.subTest(extra=extra[0]):
                self.write_archive([('fixture/file.c', b'old\n', tarfile.REGTYPE), extra])
                self.manifest['archive']['sha256'] = recipe.digest(self.archive)
                self.write_manifest()
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertFalse(self.output.exists())
                self.assertFalse((self.root / 'escape').exists())

    def test_unexpected_patched_source_is_not_accepted(self):
        self.manifest['after']['file.c'] = hashlib.sha256(b'other\n').hexdigest()
        self.write_manifest()
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse((self.output / 'prepare-result.json').exists())


if __name__ == '__main__':
    unittest.main()
