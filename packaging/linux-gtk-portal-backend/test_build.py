"""Input-admission controls for the offline staging recipe."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('gtk_recipe', Path(__file__).with_name('build.py'))
recipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recipe)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wbg-gtk-recipe-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.package = self.root / 'recipe'
        shutil.copytree(recipe.RECIPE, self.package, ignore=shutil.ignore_patterns('__pycache__'))
        self.manifest = json.loads((self.package / 'source-manifest.json').read_text())
        self.archive = self.root / 'input.tar.xz'
        self.output = self.root / 'output'

    def synthetic(self, members):
        with tarfile.open(self.archive, 'w:xz') as archive:
            for member, content in members:
                archive.addfile(member, io.BytesIO(content) if member.isfile() else None)
        self.manifest['archive']['sha256'] = recipe.digest(self.archive)
        self.manifest['before'] = {'one': hashlib.sha256(b'one').hexdigest()}
        self.manifest['source_modes'] = {'one': 0o644}
        (self.package / 'source-manifest.json').write_text(json.dumps(self.manifest))

    def member(self, suffix, kind=tarfile.REGTYPE):
        member = tarfile.TarInfo(self.manifest['archive']['prefix'] + '/' + suffix)
        member.type = kind
        member.size = 3 if kind == tarfile.REGTYPE else 0
        member.linkname = '/tmp/outside'
        return member, b'one'

    def reject(self):
        with self.assertRaises(ValueError):
            recipe.prepare(self.archive, self.output, self.package)
        self.assertFalse(self.output.exists())

    def test_archive_digest(self):
        self.archive.write_bytes(b'corrupt')
        self.reject()

    def test_traversal(self):
        self.synthetic([self.member('../outside')])
        self.reject()

    def test_symlink(self):
        self.synthetic([self.member('one', tarfile.SYMTYPE)])
        self.reject()

    def test_duplicate(self):
        self.synthetic([self.member('one'), self.member('one')])
        self.reject()

    def test_unexpected_member(self):
        self.synthetic([self.member('two')])
        self.reject()

    def test_missing_member(self):
        self.synthetic([])
        self.reject()

    def test_patch_tamper(self):
        self.synthetic([self.member('one')])
        (self.package / 'lifecycle.patch').write_text('tampered')
        self.reject()

    def test_existing_output_preserved(self):
        self.synthetic([self.member('one')])
        self.output.mkdir()
        marker = self.output / 'keep'
        marker.write_text('original')
        with self.assertRaises(ValueError):
            recipe.prepare(self.archive, self.output, self.package)
        self.assertEqual(marker.read_text(), 'original')


if __name__ == '__main__':
    unittest.main()
