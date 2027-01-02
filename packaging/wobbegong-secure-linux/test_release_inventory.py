"""Exercise the release boundary with build.py's real archive and SBOM writers."""

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from build import archive_entry, write_archive
from package_manifest import LINUX_ARCHIVE_FILES
from package_sbom import CRATES_IO, LinuxAbi, render_third_party_notices, write_sbom
from packaged_ui import UI_FILES
from release_inventory import PROGRAMS, SCOPE, TARGET, check_public_layout, compare_builds, read_build


COMMIT = "ab" * 20
PREFIX = f"wobbegong-secure-private-{COMMIT[:12]}-linux-x86_64"


class ReleaseInventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archive = self.root / (PREFIX + ".tar.gz")
        self.sbom = self.archive.with_name(self.archive.name + ".cdx.json")
        checksum = hashlib.sha256(b"fixture").hexdigest()
        (self.root / "Cargo.lock").write_text(
            '[[package]]\nname = "wbg-daemon"\nversion = "0.1.4"\n'
            '[[package]]\nname = "fixture"\nversion = "1.0.0"\n'
            f'source = "{CRATES_IO.removesuffix("#")}"\nchecksum = "{checksum}"\n'
        )
        (self.root / "Cargo.toml").write_text(
            '[workspace.package]\nversion = "0.1.4"\n[package]\nname = "wbg-daemon"\nversion.workspace = true\n'
        )
        crate = self.root / "registry" / "fixture-1.0.0"
        crate.mkdir(parents=True)
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "fixture"\nversion = "1.0.0"\nlicense = "MIT/Apache-2.0"\n'
        )
        self.license_file = crate / "LICENSE"
        self.license_file.write_text("Example notice for the test fixture.\n")
        self.builds = {TARGET: {
            "test": self.root / "Cargo.toml",
            CRATES_IO + "fixture@1.0.0": crate / "Cargo.toml",
        }}
        self.manifest = {
            "source_commit": COMMIT, "architecture": "x86_64", "embedded_source_commit": True,
            "experimental_remote": False, "pinned_remote_relays": True,
            "rustc": "rustc 1.91.0", "elf_glibc_minimum": "2.39",
        }
        self.files = {name: name.encode() for name in LINUX_ARCHIVE_FILES}
        self.files["THIRD_PARTY_NOTICES.txt"] = self.notices()
        header = bytearray(64)
        header[:7] = b"\x7fELF\x02\x01\x01"
        header[16:20] = b"\x03\0\x3e\0"
        self.abis = {}
        for name in PROGRAMS:
            self.files[name] = bytes(header) + self.files[name] + COMMIT.encode()
            self.abis[name] = LinuxAbi(
                "/lib64/ld-linux-x86-64.so.2",
                ["libc.so.6", "libm.so.6"] if name == "bin/wbgd" else ["libc.so.6"],
                {"libc.so.6": ["GLIBC_2.39" if name == "bin/wbgd" else "GLIBC_2.34"]},
                uses_relr=name == "bin/wbg",
            )
        self.assets = {name: name.encode() + (b"\0\xff" if name.endswith(".gif") else b"\r\n")
                       for name in UI_FILES}
        self.source = {f"{COMMIT}:clients/wobbegong-secure/ui/{name}": data
                       for name, data in self.assets.items()}
        self.source[f"{COMMIT}:Cargo.lock"] = (self.root / "Cargo.lock").read_bytes()
        self.files["bin/wobbegong"] += b"\0".join(self.assets.values())
        self.write_fixture()

    def notices(self):
        return render_third_party_notices(self.builds, root=self.root,
                                          artifact_name=self.archive.name, revision=COMMIT)

    def write_fixture(self):
        self.files["build.json"] = json.dumps(self.manifest).encode()
        self.files["SHA256SUMS"] = "".join(
            f"{hashlib.sha256(self.files[name]).hexdigest()}  {name}\n" for name in sorted(PROGRAMS)
        ).encode()
        write_archive(self.archive, PREFIX, {name: (data, 0o755 if name in PROGRAMS else 0o644)
                                            for name, data in self.files.items()}, False)
        self.write_inventory()

    def write_inventory(self):
        self.sbom.unlink(missing_ok=True)
        write_sbom(self.archive, self.archive.name, COMMIT, self.builds,
                   root=self.root, ui_assets=self.assets, payload=self.files,
                   native_imports={name: (TARGET, abi.imports) for name, abi in self.abis.items()},
                   linux_abis=self.abis)

    def read(self, package_version="0.1.4-1"):
        def blob(command, **kwargs):
            self.assertEqual(command[:-1], ["git", "--no-replace-objects", "cat-file", "blob"])
            self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
            self.assertFalse(kwargs.get("text"))
            if command[-1] not in self.source:
                raise subprocess.CalledProcessError(128, command)
            return self.source[command[-1]]

        def inspect(binary, reader):
            self.assertEqual(reader, "/usr/bin/readelf")
            return next(abi for name, abi in self.abis.items() if self.files[name] == binary)

        with patch("release_inventory.subprocess.check_output", side_effect=blob) as source, \
                patch("release_inventory.read_linux_abi", side_effect=inspect) as reader:
            build = read_build(self.archive, self.sbom, COMMIT, package_version)
            self.assertCountEqual([call.args[0][-1] for call in source.call_args_list], self.source)
            self.assertCountEqual([call.args[0] for call in reader.call_args_list],
                                  [self.files[name] for name in PROGRAMS])
            return build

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
        self.assertFalse(any("fixture" in warning for warning in build.notice_warnings))

    def test_pre_signing_comparison_checks_distinct_validated_snapshots(self):
        other = self.root / "second"
        other.mkdir()
        archive, inventory = other / self.archive.name, other / self.sbom.name
        archive.write_bytes(self.archive.read_bytes())
        inventory.write_bytes(self.sbom.read_bytes())

        def compare():
            compare_builds(archive, self.archive, COMMIT, "0.1.4-2")

        programs = {self.files[name]: abi for name, abi in self.abis.items()}
        self.enterContext(patch("release_inventory._source_blob",
                                side_effect=lambda commit, path: self.source[f"{commit}:{path}"]))
        self.enterContext(patch("release_inventory.read_linux_abi",
                                side_effect=lambda binary, reader: programs[binary]))
        compare()
        for new, old in ((archive, self.archive), (inventory, self.sbom)):
            new.unlink()
            new.hardlink_to(old)
            with self.assertRaisesRegex(ValueError, "separate files"):
                compare()
            new.unlink()
            new.write_bytes(old.read_bytes())

        self.sbom.write_bytes(inventory.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "inventory bytes differ"):
            compare()
        self.sbom.write_bytes(b'{"private":"not for display"}')
        with self.assertRaisesRegex(ValueError, "validate the rebuilt") as error:
            compare()
        self.assertNotIn(str(self.root), str(error.exception))
        self.assertNotIn("private", str(error.exception))

        changed = bytearray(archive.read_bytes())
        changed[4] ^= 1  # gzip timestamp only
        self.archive.write_bytes(changed)
        self.write_inventory()
        with self.assertRaisesRegex(ValueError, "identical file contents"):
            compare()
        self.files["bin/wbg"] += b"new compiler output"
        programs[self.files["bin/wbg"]] = self.abis["bin/wbg"]
        self.manifest["rustc"] = "rustc 1.92.0"
        self.files["THIRD_PARTY_NOTICES.txt"] += b"\n"
        self.write_fixture()
        with self.assertRaisesRegex(ValueError, "THIRD_PARTY_NOTICES.txt, bin/wbg, build.json"):
            compare()

    def test_public_launchers_must_match_the_archive_commit(self):
        inputs = {
            "native_layout.py": b"flag = '--offline'",
            "arch.py": b'hooks = package_hooks(profile, "arch")',
            "debian.py": b'package_hooks(profile, "debian")',
            "PKGBUILD.in": b"@INSTALL_SCRIPT@",
            "install-release.sh": b"package_update_policy() {",
            "public.desktop.in": b"Exec=/usr/bin/wobbegong",
            "public-router-settings.desktop.in": b"Exec=/usr/bin/wbg router settings",
            "native-headless.service.in": b"ExecStart=/usr/bin/wobbegong @NETWORK_FLAG@",
            "public-router.service.in": b"ExecStart=/usr/bin/wbgd --managed-router",
        }

        def source(commit, path):
            self.assertEqual(commit, COMMIT)
            return inputs[path.removeprefix("packaging/wobbegong-secure-linux/")]

        for name, data in inputs.items():
            (self.root / name).write_bytes(data)
        with patch("release_inventory._source_blob", side_effect=source):
            check_public_layout(COMMIT, self.root)
            for name, data in inputs.items():
                with self.subTest(name=name):
                    path = self.root / name
                    path.write_bytes(b"X" + data[1:])
                    with self.assertRaisesRegex(ValueError, "matching packaging checkout"):
                        check_public_layout(COMMIT, self.root)
                    path.write_bytes(data)
            menu = self.root / "public.desktop.in"
            menu.rename(self.root / "menu")
            menu.symlink_to("menu")
            with self.assertRaisesRegex(ValueError, "public.desktop.in"):
                check_public_layout(COMMIT, self.root)

    def test_only_the_packaging_revision_can_differ_from_the_daemon_build(self):
        self.read("0.1.4-2")
        with self.assertRaisesRegex(ValueError, "local wbg-daemon version"):
            self.read("0.1.5-1")
        # A registry namesake is not evidence of the installed CLI's version.
        doc = json.loads(self.sbom.read_bytes())
        daemon = next(item for item in doc["components"] if item["name"] == "wbg-daemon")
        daemon["purl"] = "pkg:cargo/wbg-daemon@0.1.4"
        daemon["hashes"] = [{"alg": "SHA-256", "content": "a" * 64}]
        lock = f"{COMMIT}:Cargo.lock"
        self.source[lock] += (
            '[[package]]\nname = "wbg-daemon"\nversion = "0.1.4"\n'
            f'source = "{CRATES_IO.removesuffix("#")}"\nchecksum = "{"a" * 64}"\n'
        ).encode()
        self.sbom.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError, "local wbg-daemon version"):
            self.read()

    def test_launcher_and_inventory_must_match_the_committed_ui(self):
        launcher = self.files["bin/wobbegong"]
        for name in ("app.js", "gif-coffee.gif"):
            with self.subTest(asset=name):
                original = self.assets[name]
                # Rebuild all payload and inventory hashes after changing one byte.
                altered = original[:-1] + b"!"
                self.files["bin/wobbegong"] = launcher.replace(original, altered)
                self.assets[name] = altered
                self.write_fixture()
                with self.assertRaisesRegex(ValueError, "UI inventory differs"):
                    self.read()
                # Declaring the right UI digest cannot fix a missing embedded asset.
                self.assets[name] = original
                self.write_fixture()
                with self.assertRaisesRegex(ValueError, "Launcher is missing"):
                    self.read()

    def test_missing_committed_asset_stops_staging(self):
        del self.source[f"{COMMIT}:clients/wobbegong-secure/ui/index.html"]
        with self.assertRaisesRegex(ValueError, "Cannot read .*index.html"):
            self.read()

    def test_each_program_must_match_its_own_elf_inventory(self):
        original = json.loads(self.sbom.read_bytes())
        for case in ("swapped imports", "interpreter", "dt-relr", "symbol-versions:libc.so.6"):
            with self.subTest(case=case):
                doc = copy.deepcopy(original)
                if case == "swapped imports":
                    # The union of all loader names still matches.
                    deps = {row["ref"]: row for row in doc["dependencies"]}
                    a, b = deps["payload:bin/wbg"], deps["payload:bin/wbgd"]
                    a["dependsOn"], b["dependsOn"] = b["dependsOn"], a["dependsOn"]
                else:
                    entries = doc["metadata"]["component"]["components"]
                    program = next(item for item in entries if item["name"] == "bin/wbg")
                    program["properties"].remove(next(p for p in program["properties"]
                                                      if p["name"] == "wobbegong:elf-" + case))
                self.sbom.write_text(json.dumps(doc))
                with self.assertRaisesRegex(ValueError, "differ.*bin/wbg"):
                    self.read()

    def test_matching_sbom_cannot_hide_incompatible_executables(self):
        original = self.abis["bin/wbgd"]
        for change, reason in (
            ({"symbol_versions": {"libc.so.6": ["GLIBC_2.40"]}}, "glibc requirement"),
            ({"symbol_versions": {"libc.so.6": ["GLIBC_2.38"]}}, "glibc requirement"),
            ({"interpreter": "/tmp/ld-linux-x86-64.so.2"}, "Linux ABI"),
        ):
            with self.subTest(change=change):
                self.abis["bin/wbgd"] = replace(original, **change)
                self.write_fixture()
                with self.assertRaisesRegex(ValueError, reason):
                    self.read()
        self.abis["bin/wbgd"] = original
        binary = bytearray(self.files["bin/wbgd"])
        binary[18:20] = (183).to_bytes(2, "little")  # EM_AARCH64
        self.files["bin/wbgd"] = bytes(binary)
        self.write_fixture()
        with self.assertRaisesRegex(ValueError, "x86-64"):
            self.read()

    def test_registry_components_must_match_bundled_notices(self):
        original = json.loads(self.sbom.read_bytes())
        for case in ("omitted crate", "different license", "different checksum", "stripped registry"):
            with self.subTest(case=case):
                doc = copy.deepcopy(original)
                crate = next(item for item in doc["components"] if item["name"] == "fixture")
                if case == "omitted crate":
                    doc["components"].remove(crate)
                elif case == "different checksum":
                    crate["hashes"][0]["content"] = "a" * 64
                elif case == "stripped registry":
                    del crate["purl"], crate["hashes"]
                else:
                    # Both SBOM fields agree with each other, but contradict the notice.
                    crate["licenses"] = [{"expression": "ISC"}]
                    next(p for p in crate["properties"]
                         if p["name"] == "wobbegong:cargo-declared-license")["value"] = "ISC"
                self.sbom.write_text(json.dumps(doc))
                with self.assertRaises(ValueError):
                    self.read()

    def test_notices_are_checked_even_when_payload_hashes_match(self):
        notices = self.files["THIRD_PARTY_NOTICES.txt"]
        start = notices.index(b"Crate: fixture 1.0.0\n")
        end = notices.index(b"\n\n", start) + 2
        entry = notices[start:end]
        for case, altered in (
            ("duplicate crate", notices[:start] + entry + notices[start:]),
            ("missing crate", notices[:start] + notices[end:]),
            ("dangling text", notices.replace(b"-> [TEXT-001]", b"-> [TEXT-999]", 1)),
        ):
            with self.subTest(case=case):
                self.assertNotEqual(altered, notices)
                self.files["THIRD_PARTY_NOTICES.txt"] = altered
                self.write_fixture()
                with self.assertRaises(ValueError):
                    self.read()

    def test_missing_crate_notice_text_is_reported_for_review(self):
        self.license_file.unlink()
        self.files["THIRD_PARTY_NOTICES.txt"] = self.notices()
        self.write_fixture()
        warnings = self.read().notice_warnings
        self.assertTrue(any("fixture" in warning and "1.0.0" in warning for warning in warnings))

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
                read_build(self.archive, self.root / name, COMMIT, "0.1.4-1")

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
