"""Focused checks for the separate native profile package path."""

import hashlib
import json
from pathlib import Path
import platform
import tempfile
import unittest

from install_linux import NATIVE_PROFILE_PROGRAMS, NATIVE_UNIT_TEMPLATES, native_build_arguments
from package_sbom import write_sbom
from smoke_native_profile_package import run_install_cycle, verify_package


ROOT = Path(__file__).resolve().parents[1]
COMMIT = "a" * 40


def native_fixture(root):
    package = root / f"wobbegong-native-profile-private-{COMMIT[:12]}-linux-{platform.machine()}"
    (package / "bin").mkdir(parents=True)
    (package / "install.sh").write_bytes((ROOT / "packaging/wobbegong-secure-linux/install.sh").read_bytes())
    (package / "install.sh").chmod(0o755)
    (package / "INSTALL.md").write_text("Native install fixture\n")
    (package / "LICENSE_POLICY.md").write_text("Test policy fixture\n")
    (package / "THIRD_PARTY_NOTICES.txt").write_text(
        "MPL-2.0 Source Availability Notice\npam-client2 0.5.5\n"
        "Apache-2.0 Section 4(b) Modification Notice\nvodozemac 0.10.0\n",
        encoding="utf-8",
    )
    for unit in NATIVE_UNIT_TEMPLATES:
        (package / unit).write_bytes((ROOT / "packaging/wobbegong-secure-linux" / unit).read_bytes())
    (package / "build.json").write_text(json.dumps({
        "source_commit": COMMIT,
        "architecture": platform.machine(),
        "experimental_remote": False,
        "embedded_source_commit": False,
        "native_profile_tools": True,
        "private_recovery_quic": True,
    }))
    checksums = []
    for name in NATIVE_PROFILE_PROGRAMS:
        program = package / "bin" / name
        program.write_bytes(b"#!/bin/sh\nexit 0\n")
        program.chmod(0o755)
        checksums.append(f"{hashlib.sha256(program.read_bytes()).hexdigest()}  bin/{name}\n")
    (package / "SHA256SUMS").write_text("".join(checksums), encoding="ascii")
    return package


class NativeProfilePackageTests(unittest.TestCase):
    def test_build_options_share_the_source_installers_full_profile(self):
        options = native_build_arguments(NATIVE_PROFILE_PROGRAMS, True)
        self.assertEqual([options[index + 1] for index, value in enumerate(options) if value == "--bin"],
                         list(NATIVE_PROFILE_PROGRAMS))
        self.assertIn("wobbegong-secure-endpoint/native-linux-live-private-revocation-evidence",
                      options[options.index("--features") + 1])
        self.assertIn("wobbegong-secure-client-session", options)

    @unittest.skipUnless(platform.system() == "Linux", "Linux installer smoke")
    def test_exact_archive_installs_reinstalls_and_removes(self):
        with tempfile.TemporaryDirectory(prefix="wbg-native-fixture-") as directory:
            package = native_fixture(Path(directory))
            checksums = verify_package(package, COMMIT)
            run_install_cycle(package, checksums)
            (package / "unexpected").write_text("extra")
            with self.assertRaisesRegex(ValueError, "unexpected or missing"):
                verify_package(package, COMMIT)
            (package / "unexpected").unlink()
            program = package / "bin" / NATIVE_PROFILE_PROGRAMS[0]
            program.write_text("tampered")
            with self.assertRaisesRegex(ValueError, "checksum differs"):
                verify_package(package, COMMIT)

    def test_native_inventory_has_no_embedded_ui_claim(self):
        with tempfile.TemporaryDirectory(prefix="wbg-native-sbom-") as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text('[workspace.package]\nversion = "1.0.0"\n')
            (root / "Cargo.lock").write_text("version = 4\npackage = []\n")
            crate = root / "crate"
            crate.mkdir()
            manifest = crate / "Cargo.toml"
            manifest.write_text('[package]\nname = "native-fixture"\nversion = "1.0.0"\n')
            artifact = root / "native.tar.gz"
            artifact.write_bytes(b"archive")
            inventory = write_sbom(
                artifact, artifact.name, COMMIT,
                {"x86_64-unknown-linux-gnu": {"fixture": manifest}},
                root=root, ui_assets={}, payload={"bin/native": b"program"}, native_imports={},
            )
            sbom = json.loads(inventory.read_text())
            properties = {item["name"]: item["value"] for item in sbom["metadata"]["properties"]}
            self.assertNotIn("wobbegong:embedded-ui-sha256", properties)
            self.assertNotIn("embedded UI", properties["wobbegong:scope"])
            self.assertEqual({item["name"] for item in sbom["metadata"]["component"]["components"]},
                             {"bin/native"})


if __name__ == "__main__":
    unittest.main()
