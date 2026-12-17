"""Tampering and result-admission tests; the actual native probe is separate."""
from pathlib import Path
import json
import shutil
import subprocess
import tempfile
import unittest

from scripts import run_pickle_cleanup_probe as probe
from scripts import validate_vodozemac_patch as patch


class PatchIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        for path in ("Cargo.toml", "Cargo.lock", "crates/secure-endpoint/Cargo.toml",
                     "testing/pickle_cleanup/Cargo.toml", "testing/pickle_cleanup/Cargo.lock",
                     patch.PROVENANCE):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(patch.ROOT / path, target)
        shutil.copytree(patch.ROOT / patch.VENDOR, self.root / patch.VENDOR)

    def refused(self):
        with self.assertRaises((ValueError, OSError, KeyError)):
            patch.validate(self.root)

    def replace(self, path, old, new):
        target = self.root / path
        data = target.read_text()
        self.assertIn(old, data)
        target.write_text(data.replace(old, new, 1))

    def test_exact_patch_and_dependency_graph(self):
        self.assertEqual(patch.validate(self.root)["files"], 52)

    def test_changed_patched_code(self):
        self.replace(patch.VENDOR + "/src/utilities/mod.rs", "Zeroizing::new", "Vec::from")
        self.refused()

    def test_removed_root_ratchet_guard(self):
        self.replace(patch.VENDOR + "/src/olm/session/root_key.rs",
                     "Box::new(Zeroizing::new([0u8; 64]))", "Box::new([0u8; 64])")
        self.refused()

    def test_changed_upstream_license(self):
        (self.root / patch.VENDOR / "LICENSE").write_text("substituted license")
        self.refused()

    def test_rewritten_provenance(self):
        target = self.root / patch.PROVENANCE
        target.write_bytes(target.read_bytes() + b" ")
        self.refused()

    def test_unlisted_build_input(self):
        (self.root / patch.VENDOR / "build.rs").write_text("fn main() {}")
        self.refused()

    def test_symlinked_file(self):
        target = self.root / patch.VENDOR / "LICENSE"
        target.unlink()
        target.symlink_to(patch.ROOT / patch.VENDOR / "LICENSE")
        self.refused()

    def test_symlinked_extra_directory(self):
        (self.root / patch.VENDOR / "extra").symlink_to(self.root, target_is_directory=True)
        self.refused()

    def test_substituted_patch_path(self):
        self.replace("Cargo.toml", 'path = "' + patch.VENDOR + '"', 'path = "third_party/other"')
        self.refused()

    def test_substituted_capture_patch_path(self):
        self.replace("Cargo.toml", 'path = "third_party/libspa-0.10.1"',
                     'path = "third_party/other"')
        self.refused()

    def test_unreviewed_additional_patch(self):
        self.replace("Cargo.toml", '[patch.crates-io]',
                     '[patch.crates-io]\nother = { path = "third_party/other" }')
        self.refused()

    def test_production_hazmat_feature(self):
        self.replace("crates/secure-endpoint/Cargo.toml",
                     'vodozemac = { version = "=0.10.0", default-features = false }',
                     'vodozemac = { version = "=0.10.0", default-features = false, features = ["low-level-api"] }')
        self.refused()

    def test_registry_production_selection(self):
        self.replace("Cargo.lock", 'name = "vodozemac"\nversion = "0.10.0"',
                     'name = "vodozemac"\nversion = "0.10.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"')
        self.refused()

    def test_reference_checksum_substitution(self):
        self.replace("testing/pickle_cleanup/Cargo.lock", patch.ARCHIVE_SHA256, "0" * 64)
        self.refused()

    def test_fixture_dependency_version_drift(self):
        self.replace("testing/pickle_cleanup/Cargo.lock", 'name = "libc"\nversion = "0.2.183"',
                     'name = "libc"\nversion = "0.2.186"')
        self.refused()


class PacketAndProbeTests(unittest.TestCase):
    def test_root_ratchet_tag_requires_exact_success(self):
        tag = "ab" * 64
        self.assertEqual(probe.check_root_tag(
            subprocess.CompletedProcess([], 0, tag + "\n", "")), tag)
        for code, output, error in ((1, tag + "\n", ""), (0, tag, ""),
                                    (0, tag + "\n", "unexpected"),
                                    (0, "gg" * 64 + "\n", ""),
                                    (0, tag + "\nextra\n", "")):
            with self.subTest(code=code, output=output, error=error):
                with self.assertRaises(ValueError):
                    probe.check_root_tag(subprocess.CompletedProcess([], code, output, error))

    def test_only_exact_third_party_and_fixture_paths(self):
        inventory = json.loads((patch.ROOT / patch.packet.SOURCE_LIST).read_text())["files"]
        selected = patch.packet.VODOZEMAC_PATCH_SOURCES
        self.assertEqual(len(selected), 59)
        self.assertTrue(selected <= set(inventory))
        for path in selected:
            self.assertTrue(patch.packet._relative(path), path)
        for path in (patch.VENDOR + "/.env", patch.VENDOR + "/build.rs",
                     patch.VENDOR + "/src/other.rs", patch.VENDOR + "/../Cargo.toml",
                     "testing/pickle_cleanup/target/debug/probe", "third_party/other/LICENSE"):
            self.assertFalse(patch.packet._relative(path), path)

    def test_baseline_must_reproduce_and_patch_must_clear(self):
        def result(count):
            return subprocess.CompletedProcess([], 0, "fixture=passed\n",
                                               f"WOBBEGONG_PICKLE_CLEANUP_MATCHES={count}\n")
        self.assertEqual(probe.check_result(result(1), "fixture=passed", True), 1)
        self.assertEqual(probe.check_result(result(0), "fixture=passed", False), 0)
        for count, baseline in ((0, True), (1, False)):
            with self.assertRaises(ValueError):
                probe.check_result(result(count), "fixture=passed", baseline)

    def test_failed_or_missing_or_extra_probe_output_refuses(self):
        good = "WOBBEGONG_PICKLE_CLEANUP_MATCHES=0\n"
        for status, stdout, stderr in ((1, "ok\n", good), (0, "wrong\n", good),
                                       (0, "ok\n", ""), (0, "ok\n", good + good),
                                       (0, "ok\n", good + "unexpected\n")):
            with self.subTest(status=status, stdout=stdout, stderr=stderr):
                with self.assertRaises(ValueError):
                    probe.check_result(subprocess.CompletedProcess([], status, stdout, stderr),
                                       "ok", False)


if __name__ == "__main__":
    unittest.main()
