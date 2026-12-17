import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from bundle import bundle, LIBRARIES, FONT_FILES
from prepare import digest, inventory


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.recipe = self.root / 'recipe'
        self.prepared = self.root / 'prepared'
        self.candidate = self.root / 'candidate'
        self.output = self.root / 'bundle'
        self.font_assets = self.root / 'fonts'
        self.font_assets.mkdir()
        for name in FONT_FILES:
            path = self.font_assets / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(('fixture ' + name).encode())
        self.font_pins = inventory(self.font_assets)
        replacement = patch.dict(FONT_FILES, self.font_pins, clear=True)
        replacement.start(); self.addCleanup(replacement.stop)
        self.write_json(self.font_assets / 'font-manifest.json', dict(
            upstream_revision='99701e07d3d1fe1bdbcdb14964547f0fd592966f', files=self.font_pins))
        self.recipe.mkdir(); self.prepared.mkdir(); self.candidate.mkdir()
        (self.recipe / 'licenses').mkdir()
        (self.prepared / 'source').mkdir()
        (self.prepared / 'source/COPYING').write_text('fixture notice')
        for name in ['prepare.py', 'build.py', 'at-spi2-core.patch', 'README.md']:
            (self.recipe / name).write_text('fixture recipe')
        (self.recipe / 'licenses/COPYING.at-spi2-core').write_text('fixture notice')
        self.archive = self.root / 'upstream.tar.xz'
        self.archive.write_bytes(b'fixture archive')
        self.write_json(self.recipe / 'at-spi2-core.json', dict(
            after=inventory(self.prepared / 'source'),
            archives=[dict(filename=self.archive.name, sha256=digest(self.archive))]))
        self.write_json(self.prepared / 'prepare-result.json', dict(
            prepared=True, manifest_sha256=digest(self.recipe / 'at-spi2-core.json'),
            recipe_sha256=digest(self.recipe / 'prepare.py'),
            patch_sha256=digest(self.recipe / 'at-spi2-core.patch')))
        artifacts = {}
        for n in LIBRARIES:
            p = self.prepared / n; p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(n.encode()); artifacts[n] = dict(sha256=digest(p))
        self.write_json(self.prepared / 'build-result.json', dict(
            passed=True, source_pins_valid=True, artifacts=artifacts,
            manifest_sha256=digest(self.recipe / 'at-spi2-core.json'),
            builder_sha256=digest(self.recipe / 'build.py')))
        self.app = self.candidate / 'wobbegong_flutter_candidate'
        self.app.write_text('#!/usr/bin/python3\nimport os,sys,json\n'
                            'print(json.dumps([os.environ["LD_LIBRARY_PATH"],os.environ["FONTCONFIG_FILE"],sys.argv[1:]]))\n')
        self.app.chmod(0o755)
        self.candidate_manifest = self.root / 'candidate.json'
        self.write_json(self.candidate_manifest, dict(bundle_pins=inventory(self.candidate)))

    @staticmethod
    def write_json(path, value):
        path.write_text(json.dumps(value))

    def package(self):
        return bundle(self.candidate, self.candidate_manifest, self.prepared,
                      self.archive, self.output, self.recipe, self.font_assets)

    def test_exact_package_and_independent_library_copies(self):
        result = self.package()
        self.assertTrue(result['packaged']); self.assertFalse(result['production_accepted'])
        self.assertEqual(digest(self.app), digest(self.output / self.app.name))
        for original, installed in LIBRARIES.items():
            p = self.output / 'lib' / installed
            self.assertEqual(digest(p), digest(self.prepared / original))
            self.assertNotEqual(p.stat().st_ino, (self.prepared / original).stat().st_ino)

    def test_relocation_arguments_and_environment(self):
        self.package()
        moved = self.root / "relocated ' bundle with spaces"
        self.output.rename(moved)
        args = ['two words', "quote'", '$(not executed)', '', '--flag']
        env = dict(os.environ, LD_LIBRARY_PATH='/foreign/libraries', CDPATH='/foreign',
                   FONTCONFIG_FILE='/foreign/fonts.conf')
        result = subprocess.run([str(moved / 'run-wobbegong-flutter'), *args],
                                cwd='/', env=env, capture_output=True, text=True, timeout=5, check=True)
        self.assertEqual(json.loads(result.stdout),
                         [str(moved / 'lib'), str(moved / 'fontconfig/fonts.conf'), args])

    def test_missing_each_font_asset_refuses_before_application(self):
        self.package()
        for name in FONT_FILES:
            path = self.output / name; data = path.read_bytes(); path.unlink()
            result = subprocess.run([str(self.output / 'run-wobbegong-flutter')],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 78); self.assertEqual(result.stdout, b'')
            path.write_bytes(data)

    def test_font_tampering_refused_before_output(self):
        (self.font_assets / 'fontconfig/fonts/NotoColorEmoji.ttf').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'font assets changed'): self.package()
        self.assertFalse(self.output.exists())

    def test_extra_font_asset_refused(self):
        (self.font_assets / 'extra').write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError, 'font assets changed'): self.package()

    def test_font_manifest_tampering_refused(self):
        self.write_json(self.font_assets / 'font-manifest.json',
                        dict(upstream_revision='foreign', files=self.font_pins))
        with self.assertRaisesRegex(ValueError, 'font manifest changed'): self.package()

    def test_font_symlink_refused(self):
        path = self.font_assets / 'fontconfig/fonts/NotoColorEmoji.ttf'
        data = path.read_bytes(); path.unlink()
        target = self.root / 'foreign-font'; target.write_bytes(data); path.symlink_to(target)
        with self.assertRaisesRegex(ValueError, 'source symlink'): self.package()

    def test_missing_each_library_refuses_before_application(self):
        self.package()
        for name in LIBRARIES.values():
            p = self.output / 'lib' / name; data = p.read_bytes(); p.unlink()
            result = subprocess.run([str(self.output / 'run-wobbegong-flutter')],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 78); self.assertEqual(result.stdout, b'')
            p.write_bytes(data)

    def test_launcher_has_no_hash_lock_on_replacement(self):
        self.package()
        for n in LIBRARIES.values():
            (self.output / 'lib' / n).write_bytes(b'replacement fixture')
        result = subprocess.run([str(self.output / 'run-wobbegong-flutter')],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)

    def test_existing_output_preserved(self):
        self.output.mkdir(); (self.output / 'keep').write_text('owned')
        with self.assertRaisesRegex(ValueError, 'output must not exist'): self.package()
        self.assertEqual((self.output / 'keep').read_text(), 'owned')

    def test_candidate_tampering_refused(self):
        self.app.write_text('changed')
        with self.assertRaisesRegex(ValueError, 'candidate bundle changed'): self.package()
        self.assertFalse(self.output.exists())

    def test_library_tampering_refused(self):
        (self.prepared / next(iter(LIBRARIES))).write_text('changed')
        with self.assertRaisesRegex(ValueError, 'dependency artifact changed'): self.package()

    def test_source_tampering_refused(self):
        (self.prepared / 'source/extra').write_text('changed')
        with self.assertRaisesRegex(ValueError, 'dependency source changed'): self.package()

    def test_notice_tampering_refused(self):
        (self.recipe / 'licenses/COPYING.at-spi2-core').write_text('changed')
        with self.assertRaisesRegex(ValueError, 'upstream notice changed'): self.package()

    def test_archive_tampering_refused(self):
        self.archive.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'upstream archive changed'): self.package()

    def test_recipe_tampering_refused(self):
        (self.recipe / 'build.py').write_text('changed')
        with self.assertRaisesRegex(ValueError, 'dependency recipe changed'): self.package()

    def test_symlink_in_candidate_refused(self):
        (self.candidate / 'foreign').symlink_to(self.archive)
        with self.assertRaisesRegex(ValueError, 'source symlink'): self.package()


if __name__ == '__main__':
    unittest.main()
