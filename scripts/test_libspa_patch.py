"""Refusal controls for the staged capture binding's source identity."""
from pathlib import Path
import shutil
import tempfile
import unittest

if __package__:
    from . import validate_libspa_patch as validator
else:
    import validate_libspa_patch as validator


class SourceIdentityTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix='wbg-libspa-identity-')
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        (self.root / 'third_party').mkdir()
        shutil.copytree(validator.ROOT / validator.VENDOR, self.root / validator.VENDOR)
        for name in [validator.PROVENANCE, validator.PATCH]:
            shutil.copy2(validator.ROOT / name, self.root / name)
        for name in ['Cargo.toml', 'Cargo.lock']:
            shutil.copy2(validator.ROOT / name, self.root / name)

    def reject(self):
        with self.assertRaises((ValueError, OSError)):
            validator.validate(self.root)

    def test_exact_source(self):
        self.assertEqual(validator.validate(self.root)['files'], 36)

    def test_exact_workspace_selection(self):
        self.assertTrue(validator.validate_workspace(self.root)['workspace_path_selected'])

    def reject_workspace_edit(self, name, old, new):
        path = self.root / name
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1))
        with self.assertRaises((ValueError, OSError)):
            validator.validate_workspace(self.root)

    def test_substituted_workspace_path(self):
        self.reject_workspace_edit('Cargo.toml', 'path = "' + validator.VENDOR + '"',
                                   'path = "third_party/other"')

    def test_extra_workspace_patch(self):
        self.reject_workspace_edit('Cargo.toml', '[patch.crates-io]',
                                   '[patch.crates-io]\nother = { path = "other" }')

    def test_registry_lock_selection(self):
        self.reject_workspace_edit('Cargo.lock', 'name = "libspa"\nversion = "0.10.1"',
                                   'name = "libspa"\nversion = "0.10.1"\nsource = "registry"')

    def test_missing_workspace_exclusion(self):
        self.reject_workspace_edit('Cargo.toml', ', "' + validator.VENDOR + '"', '')

    def test_changed_runtime(self):
        (self.root / validator.VENDOR / 'src/buffer/mod.rs').write_text('changed')
        self.reject()

    def test_changed_unpatched_source(self):
        (self.root / validator.VENDOR / 'src/lib.rs').write_text('changed')
        self.reject()

    def test_missing_license(self):
        (self.root / validator.VENDOR / 'LICENSE').unlink()
        self.reject()

    def test_extra_source(self):
        (self.root / validator.VENDOR / 'extra.rs').write_text('extra')
        self.reject()

    def test_replaced_provenance(self):
        with (self.root / validator.PROVENANCE).open('a') as file:
            file.write(' ')
        self.reject()

    def test_changed_patch(self):
        (self.root / validator.PATCH).write_text('changed')
        self.reject()

    def test_symlink_source(self):
        source = self.root / validator.VENDOR / 'src/lib.rs'
        source.unlink()
        source.symlink_to(validator.ROOT / validator.VENDOR / 'src/lib.rs')
        self.reject()


if __name__ == '__main__':
    unittest.main()
