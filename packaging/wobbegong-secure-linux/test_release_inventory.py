"""Exercise the release boundary with build.py's real archive and SBOM writers."""

import copy
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from build import archive_entry, write_archive
from package_manifest import LINUX_ARCHIVE_FILES
from package_sbom import write_sbom
from packaged_ui import UI_FILES
from release_inventory import PROGRAMS, SCOPE, TARGET, read_build


COMMIT = "ab" * 20
PREFIX = f"wobbegong-secure-private-{COMMIT[:12]}-linux-x86_64"


class ReleaseInventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archive = self.root / (PREFIX + ".tar.gz")
        self.sbom = self.archive.with_name(self.archive.name + ".cdx.json")
        (self.root / "Cargo.lock").write_text("package = []\n")
        (self.root / "Cargo.toml").write_text(
            '[workspace.package]\nversion = "0.1.4"\n[package]\nname = "wbg-daemon"\nversion.workspace = true\n'
        )
        self.manifest = {
            "source_commit": COMMIT, "architecture": "x86_64", "embedded_source_commit": True,
            "experimental_remote": False, "pinned_remote_relays": True,
            "rustc": "rustc 1.91.0", "elf_glibc_minimum": "2.39",
        }
        self.files = {name: name.encode() for name in LINUX_ARCHIVE_FILES}
        for name in PROGRAMS:
            self.files[name] += COMMIT.encode()
        self.write_fixture()

    def write_fixture(self):
        self.files["build.json"] = json.dumps(self.manifest).encode()
        self.files["SHA256SUMS"] = "".join(
            f"{hashlib.sha256(self.files[name]).hexdigest()}  {name}\n" for name in sorted(PROGRAMS)
        ).encode()
        write_archive(self.archive, PREFIX, {name: (data, 0o755 if name in PROGRAMS else 0o644)
                                            for name, data in self.files.items()}, False)
        self.sbom.unlink(missing_ok=True)
        write_sbom(self.archive, self.archive.name, COMMIT, {TARGET: {"test": self.root / "Cargo.toml"}},
                   root=self.root, ui_assets={name: name.encode() for name in UI_FILES}, payload=self.files,
                   native_imports={name: (TARGET, ["libc.so.6"]) for name in PROGRAMS})

    def read(self):
        return read_build(self.archive, self.sbom, COMMIT)

    def test_consistent_inputs_are_staged_from_the_verified_snapshots(self):
        build = self.read()
        self.assertEqual(build.archive_identity, {
            "name": self.archive.name, "size": self.archive.stat().st_size,
            "sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
        })
        original = self.sbom.read_bytes()
        self.sbom.write_bytes(b"replaced")
        self.assertEqual(build.sbom_bytes, original)
        self.assertEqual(build.payload, {name: self.files[name] for name in PROGRAMS})
        self.assertEqual(build.manifest, self.manifest)
        self.assertEqual(build.notices, self.files["THIRD_PARTY_NOTICES.txt"])
        self.assertEqual(build.scope, SCOPE)

    def test_mismatched_or_ambiguous_inventory_is_refused(self):
        original = json.loads(self.sbom.read_bytes())
        for case in ("archive", "commit", "dirty", "scope", "composition", "duplicate property",
                     "duplicate file", "missing file", "build.json", "bin/wbg", "UI", "imports", "path"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                doc = copy.deepcopy(original)
                root = doc["metadata"]["component"]
                properties = doc["metadata"]["properties"]
                rows = root["components"]
                if case == "archive":
                    root["hashes"][0]["content"] = "0" * 64
                elif case in ("commit", "dirty", "scope", "UI"):
                    key = {"commit": "source-commit", "dirty": "tracked-source-modified",
                           "scope": "scope", "UI": "embedded-ui-sha256"}[case]
                    next(p for p in properties if p["name"] == "wobbegong:" + key)["value"] = "changed"
                elif case == "composition":
                    doc["compositions"][0]["aggregate"] = "complete"
                elif case == "duplicate property":
                    properties.append(properties[0])
                elif case == "duplicate file":
                    rows.append(rows[0])
                elif case == "missing file":
                    rows.pop(0)
                elif case == "imports":
                    doc["dependencies"][0]["dependsOn"].append("unknown")
                elif case == "path":
                    doc["extra"] = "/home/example/build"
                else:
                    next(row for row in rows if row["name"] == case)["hashes"][0]["content"] = "0" * 64
                self.sbom.write_text(json.dumps(doc))
                self.read()

    def test_duplicate_json_keys_and_output_collisions_are_refused(self):
        self.sbom.write_bytes(b'{"version": 1,' + self.sbom.read_bytes()[1:])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.read()
        for name in ("install-linux.sh", "build.json", "wobbegong.gpg"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "canonical"):
                read_build(self.archive, self.root / name, COMMIT)

    def test_even_a_matching_inventory_cannot_approve_unsafe_inputs(self):
        for key, value in (("elf_glibc_minimum", "2.40"), ("experimental_remote", True),
                           ("architecture", "aarch64"), ("source_commit", "cd" * 20)):
            with self.subTest(key=key):
                previous = self.manifest[key]
                self.manifest[key] = value
                self.write_fixture()
                with self.assertRaises(ValueError):
                    self.read()
                self.manifest[key] = previous
        self.files["bin/wbg"] += b"/home/example/build"
        self.write_fixture()
        with self.assertRaisesRegex(ValueError, "home path"):
            self.read()

    def test_duplicate_archive_member_is_refused_before_extraction(self):
        with tarfile.open(self.archive, mode="w:gz") as archive:
            for _ in range(2):
                archive_entry(archive, PREFIX + "/build.json", self.files["build.json"], 0o644)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.read()


if __name__ == "__main__":
    unittest.main()
