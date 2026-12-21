"""Exercise private package verification and installation with disposable signing keys."""

import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_package
import fetch_test_package
import install_linux
import package_manifest
from package_manifest import SIGNATURE_NAMESPACE, system_ssh_keygen, write_manifest
from package_sbom import (
    CRATES_IO, LinuxAbi, cargo_build_packages, normalize_spdx_expression, read_linux_abi, read_native_imports,
    render_third_party_notices, sbom_path, write_sbom,
)


SCRIPT = Path(__file__).with_name("package_manifest.py").resolve()
BUILD_SCRIPT = SCRIPT.with_name("build_package.py")
REVISION = "2" * 40
LINUX_INSTALLER = SCRIPT.parents[1] / "packaging/wobbegong-secure-linux/install.sh"
WINDOWS_INSTALLER = SCRIPT.parents[1] / "packaging/wobbegong-secure-windows/install.ps1"


def generate_key(key):
    subprocess.run(
        [system_ssh_keygen(), "-q", "-t", "ed25519", "-f", key, "-N", ""],
        check=True, capture_output=True, timeout=5,
    )
    return key


def sign_manifest(manifest, key, namespace=SIGNATURE_NAMESPACE):
    subprocess.run(
        [system_ssh_keygen(), "-Y", "sign", "-f", key, "-n", namespace, manifest],
        check=True, capture_output=True, timeout=5,
    )


def revoke_publisher(revocations, key):
    subprocess.run(
        [system_ssh_keygen(), "-k", "-f", revocations, key.with_suffix(".pub")],
        check=True, capture_output=True, timeout=5,
    )


class PackageSignatureTests(unittest.TestCase):
    @unittest.skipUnless(platform.system() == "Linux", "batch package builds require Linux")
    def test_batch_build_publishes_only_after_all_targets_finish(self):
        with tempfile.TemporaryDirectory(prefix="wbg-batch-package-") as directory:
            root = Path(directory)
            output = root / "desktop packages"
            rustup = root / "rustup"
            rustup.touch()
            run_targets = []
            fail_windows = True

            def pack(command, **kwargs):
                target = command[command.index("--platform") + 1]
                run_targets.append(target)
                staging = Path(command[command.index("--output-dir") + 1])
                self.assertNotEqual(staging, output)
                self.assertFalse(output.exists())
                if target == "windows" and fail_windows:
                    raise subprocess.CalledProcessError(1, command)
                package = staging / {"linux": "linux.tar.gz", "windows": "windows.zip"}[target]
                package.write_bytes(target.encode())
                sbom_path(package).write_bytes(b"fixture inventory")

            args = ["build_package.py", "linux", "windows", "--target-dir", str(root),
                    "--output-dir", str(output)]
            with (patch.object(sys, "argv", args),
                  patch.object(sys, "stdout", new=io.StringIO()),
                  patch.object(build_package.platform, "machine", return_value="x86_64"),
                  patch.object(build_package.shutil, "which", return_value=rustup),
                  patch.object(build_package, "source_revision", return_value=REVISION),
                  patch.object(build_package, "rust_environment", return_value={}),
                  patch.object(build_package, "windows_toolchain", return_value=root / "llvm"),
                  patch.object(build_package.subprocess, "run", side_effect=pack)):
                with self.assertRaises(subprocess.CalledProcessError):
                    build_package.main()
                self.assertFalse(output.exists())
                self.assertEqual(list(root.glob(".wbg-package-build-*")), [])
                fail_windows = False
                build_package.main()

            self.assertEqual(run_targets, ["linux", "windows", "linux", "windows"])
            manifest = json.loads((output / package_manifest.MANIFEST_NAME).read_text())
            self.assertEqual(manifest["source_commit"], REVISION)
            self.assertEqual(set(manifest["artifacts"]), {
                "linux.tar.gz", "linux.tar.gz.cdx.json", "windows.zip", "windows.zip.cdx.json",
            })
            self.assertEqual(list(root.glob(".wbg-package-build-*")), [])

    def test_fetch_verifies_the_approved_release_before_staging(self):
        with tempfile.TemporaryDirectory(prefix="wbg-test-release-") as directory:
            root = Path(directory)
            release = root / "release"
            release.mkdir()
            package = release / f"wobbegong-secure-private-{REVISION[:12]}-linux-x86_64.tar.gz"
            package.write_bytes(b"fixture package")
            inventory = sbom_path(package)
            inventory.write_bytes(b"fixture inventory")
            manifest = write_manifest(release, REVISION, [package, inventory])
            key = generate_key(root / "publisher")
            sign_manifest(manifest, key)
            trusted_key = key.with_suffix(".pub")
            other_key = generate_key(root / "other").with_suffix(".pub")
            output = root / "verified package"
            tag = "alpha-2"
            requested = []

            def download(gh, selected_tag, path, maximum):
                self.assertEqual((gh, selected_tag), ("fixture-gh", tag))
                requested.append(path.name)
                contents = (release / path.name).read_bytes()
                self.assertLessEqual(len(contents), maximum)
                path.write_bytes(contents)

            def fetch(commit=REVISION, publisher=trusted_key):
                requested.clear()
                return fetch_test_package.fetch_package(tag, package.name, commit, publisher, output)

            metadata = [manifest.name, fetch_test_package.SIGNATURE_NAME]
            full_request = [*metadata, package.name, inventory.name]
            with (patch.object(fetch_test_package.shutil, "which", return_value="fixture-gh"),
                  patch.object(fetch_test_package, "download_asset", side_effect=download)):
                with self.assertRaisesRegex(ValueError, "differs from the expected commit"):
                    fetch(commit="3" * 40)
                self.assertEqual(requested, metadata)
                self.assertFalse(output.exists())
                with self.assertRaisesRegex(ValueError, "did not verify with the pinned publisher key"):
                    fetch(publisher=other_key)
                self.assertEqual(requested, metadata)
                self.assertFalse(output.exists())

                revoke_publisher(root / package_manifest.REVOCATIONS_NAME, key)
                with self.assertRaisesRegex(ValueError, "local revocation list"):
                    fetch()
                self.assertEqual(requested, metadata)
                self.assertFalse(output.exists())
                (root / package_manifest.REVOCATIONS_NAME).unlink()

                inventory.write_bytes(b"changed inventory")
                with self.assertRaisesRegex(ValueError, "checksum differs"):
                    fetch()
                self.assertEqual(requested, full_request)
                self.assertFalse(output.exists())
                inventory.write_bytes(b"fixture inventory")

                self.assertEqual(fetch(), output / package.name)
                self.assertEqual(requested, full_request)
                self.assertEqual({path.name for path in output.iterdir()}, set(full_request))
                self.assertEqual((output / package.name).read_bytes(), package.read_bytes())
                with self.assertRaisesRegex(ValueError, "must name a new directory"):
                    fetch()
                self.assertEqual(requested, [])

    def test_fetch_transport_bounds_bytes_and_wait_time(self):
        with tempfile.TemporaryDirectory(prefix="wbg-test-download-") as directory:
            root = Path(directory)
            popen = subprocess.Popen

            def fixture(stdout_code):
                def start(command, **kwargs):
                    self.assertEqual(command, [
                        "fixture-gh", "release", "download", "alpha-2", "--repo", fetch_test_package.REPOSITORY,
                        "--pattern", "package.zip", "--output", "-",
                    ])
                    self.assertEqual(kwargs["env"]["GH_PROMPT_DISABLED"], "1")
                    return popen([sys.executable, "-c", stdout_code], **kwargs)
                return patch.object(fetch_test_package.subprocess, "Popen", side_effect=start)

            path = root / "package.zip"
            with fixture("import sys; sys.stdout.buffer.write(b'long asset')"):
                with self.assertRaisesRegex(ValueError, "exceeds its download size limit"):
                    fetch_test_package.download_asset("fixture-gh", "alpha-2", path, 4)
            self.assertLessEqual(path.stat().st_size, 4)
            path.unlink()
            with fixture("import time; time.sleep(10)"), patch.object(fetch_test_package, "DOWNLOAD_TIMEOUT", 0.1):
                with self.assertRaisesRegex(ValueError, "timed out"):
                    fetch_test_package.download_asset("fixture-gh", "alpha-2", path, 16)

    def test_collect_packages_requires_one_commit_and_unchanged_inputs(self):
        with tempfile.TemporaryDirectory(prefix="wbg-package-collection-") as directory:
            root = Path(directory)
            sources = [root / name for name in ("archives", "debian", "arch")]
            for source in sources:
                source.mkdir()
            expected = {}
            for source, names in zip(sources, [
                ("test-linux.tar.gz", "test-windows.zip", "test-android.apk"),
                ("test_0.1~test.123+git.2222_amd64.deb",),
                ("test-0.1.r123.g2222-1-x86_64.pkg.tar.zst",),
            ], strict=True):
                artifacts = []
                for name in names:
                    package = source / name
                    package.write_bytes(f"fixture for {name}".encode())
                    inventory = sbom_path(package)
                    inventory.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
                    artifacts.extend((package, inventory))
                manifest = write_manifest(source, REVISION, artifacts)
                expected.update(json.loads(manifest.read_bytes())["artifacts"])

            def collect(output, *directories):
                return subprocess.run([sys.executable, BUILD_SCRIPT, "collect", "--commit", REVISION,
                                       "--output-dir", output, *(directories or sources)],
                                      capture_output=True, text=True, timeout=10)

            output = root / "collected packages"
            result = collect(output)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest_path = output / package_manifest.MANIFEST_NAME
            original = manifest_path.read_bytes()
            manifest = json.loads(original)
            self.assertEqual(manifest["source_commit"], REVISION)
            self.assertEqual(manifest["artifacts"], expected)
            self.assertEqual({path.name for path in output.iterdir()}, set(expected) | {manifest_path.name})

            refused = collect(output)
            self.assertIn("must name a new directory", refused.stderr)
            self.assertEqual(manifest_path.read_bytes(), original)
            bad_output = root / "rejected"
            refused = collect(bad_output, sources[0], sources[0])
            self.assertIn("duplicate package or inventory filename", refused.stderr)
            self.assertFalse(bad_output.exists())

            arch_manifest = sources[2] / package_manifest.MANIFEST_NAME
            unchanged = arch_manifest.read_bytes()
            modified = json.loads(unchanged)
            modified["source_commit"] = "3" * 40
            arch_manifest.write_text(json.dumps(modified), encoding="utf-8")
            refused = collect(bad_output)
            self.assertIn("differs from the expected source commit", refused.stderr)
            self.assertFalse(bad_output.exists())
            arch_manifest.write_bytes(unchanged)

            modified = json.loads(unchanged)
            name = next(iter(modified["artifacts"]))
            modified["artifacts"]["../" + name] = modified["artifacts"].pop(name)
            arch_manifest.write_text(json.dumps(modified), encoding="utf-8")
            refused = collect(bad_output)
            self.assertIn("unsafe filename", refused.stderr)
            self.assertFalse(bad_output.exists())
            arch_manifest.write_bytes(unchanged)

            inventory = sbom_path(sources[0] / "test-linux.tar.gz")
            inventory.write_bytes(inventory.read_bytes().replace(b"CycloneDX", b"CycloneXX"))
            refused = collect(bad_output)
            self.assertIn("build output does not match its manifest", refused.stderr)
            self.assertFalse(bad_output.exists())

    def test_collect_packages_rejects_changed_staged_bytes(self):
        with tempfile.TemporaryDirectory(prefix="wbg-package-collection-") as directory:
            root = Path(directory)
            source = root / "build"
            source.mkdir()
            package = source / "test-windows.zip"
            package.write_bytes(b"original package bytes")
            inventory = sbom_path(package)
            inventory.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
            write_manifest(source, REVISION, [package, inventory])
            output = root / "collected"
            copy = package_manifest.snapshot_digest

            def damage_snapshot(original, snapshot, size):
                digest = copy(original, snapshot, size)
                if Path(snapshot.name).name == package.name:
                    snapshot.seek(0)
                    snapshot.write(b"X")
                return digest

            with patch.object(package_manifest, "snapshot_digest", side_effect=damage_snapshot):
                with self.assertRaisesRegex(ValueError, "staged package or inventory changed"):
                    build_package.collect_packages([source], output, REVISION)
            self.assertFalse(output.exists())
            self.assertEqual(package.read_bytes(), b"original package bytes")

    def test_native_imports_read_elf_and_pe_names_without_exposing_paths(self):
        elf = " 0x0001 (NEEDED) Shared library: [libc.so.6]\n"
        with patch("package_sbom.subprocess.check_output", return_value=elf):
            self.assertEqual(read_native_imports(b"\x7fELFfixture", "readelf"), ["libc.so.6"])
        coff = "Import {\n  Name: KERNEL32.dll\n}\nDelayImport {\n  Name: libunwind.dll\n}\n"
        with patch("package_sbom.subprocess.check_output", return_value=coff):
            self.assertEqual(read_native_imports(b"MZfixture", "llvm-readobj", coff=True),
                             ["kernel32.dll", "libunwind.dll"])
        with patch("package_sbom.subprocess.check_output", return_value=elf.replace("libc.so.6", "/tmp/libc.so.6")):
            with self.assertRaisesRegex(ValueError, "safely identify"):
                read_native_imports(b"\x7fELFfixture", "readelf")

    def test_linux_abi_keeps_requirements_with_their_own_library(self):
        elf = (
            "  INTERP          0x000001\n"
            "      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n"
            " 0x0001 (NEEDED) Shared library: [libc.so.6]\n"
            " 0x0001 (NEEDED) Shared library: [libgcc_s.so.1]\n"
            " 0x0002 (RELR) 0x00000080\n"
            " 0x0003 (VERNEEDNUM) 2\n"
            "  000000: Version: 1  File: libc.so.6  Cnt: 2\n"
            "  0x0020:   Name: GLIBC_2.9  Flags: none  Version: 2\n"
            "  0x0030:   Name: GLIBC_2.34  Flags: none  Version: 3\n"
            "  000040: Version: 1  File: libgcc_s.so.1  Cnt: 1\n"
            "  0x0050:   Name: GCC_4.2.0  Flags: none  Version: 4\n"
        )
        with patch("package_sbom.subprocess.check_output", return_value=elf):
            abi = read_linux_abi(b"\x7fELFfixture", "readelf")
        self.assertEqual(abi.interpreter, "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(abi.symbol_versions, {"libc.so.6": ["GLIBC_2.34", "GLIBC_2.9"],
                                               "libgcc_s.so.1": ["GCC_4.2.0"]})
        self.assertEqual(abi.minimum_glibc(), (2, 36, 0))
        for invalid in (elf.replace("Cnt: 2", "Cnt: 3"), elf.replace("File: libc.so.6", "File: missing.so")):
            with patch("package_sbom.subprocess.check_output", return_value=invalid):
                with self.assertRaisesRegex(ValueError, "do not match"):
                    read_linux_abi(b"\x7fELFfixture", "readelf")
        with patch("package_sbom.subprocess.check_output", return_value=elf.replace("GLIBC_2.34", "GLIBC_PRIVATE")):
            with self.assertRaisesRegex(ValueError, "Unknown glibc ABI"):
                read_linux_abi(b"\x7fELFfixture", "readelf").minimum_glibc()

    def test_cargo_sbom_records_build_targets_and_signed_artifact_identity(self):
        with tempfile.TemporaryDirectory(prefix="wbg-sbom-check-") as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n')
            app = root / "application.toml"
            app.write_text('[package]\nname = "wbg-fixture"\nversion.workspace = true\n')
            registry = root / "crate.toml"
            registry.write_text('[package]\nname = "test-crate"\nversion = "1.0.0"\nlicense = "MIT"\n')
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "test-crate"\nversion = "1.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{"3" * 64}"\n'
            )
            app_id = "path+file:///fixture#wbg-fixture@0.1.0"
            registry_id = "registry+https://github.com/rust-lang/crates.io-index#test-crate@1.0.0"
            messages = [
                {"reason": "compiler-artifact", "package_id": app_id, "manifest_path": str(app), "fresh": True},
                {"reason": "compiler-artifact", "package_id": registry_id, "manifest_path": str(registry)},
                {"reason": "build-finished", "success": True},
            ]
            stdout = "\n".join(map(json.dumps, messages))
            with patch("package_sbom.subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout)):
                packages = cargo_build_packages(["cargo", "build"], root=root, env={})
            self.assertEqual(packages, {app_id: app, registry_id: registry})

            artifact = root / "test.apk"
            artifact.write_bytes(b"disposable package fixture")
            engine = "lib/arm64-v8a/libwobbegong.so"
            sbom = write_sbom(artifact, artifact.name, REVISION, {
                "aarch64-linux-android": packages, "x86_64-linux-android": {app_id: app},
            }, root=root, ui_assets={"app.js": b"script"}, payload={engine: b"engine"},
                native_imports={engine: ("aarch64-linux-android", ["libc.so"])})
            self.assertEqual(sbom, sbom_path(artifact))
            text = sbom.read_text()
            self.assertNotIn(str(root), text)
            inventory = json.loads(text)
            self.assertEqual(inventory["bomFormat"], "CycloneDX")
            self.assertEqual(inventory["compositions"][0]["aggregate"], "incomplete")
            identity = inventory["metadata"]["component"]
            self.assertEqual(identity["name"], artifact.name)
            self.assertEqual(identity["hashes"][0]["content"], hashlib.sha256(artifact.read_bytes()).hexdigest())
            assembly = {component["name"]: component for component in identity["components"]}
            self.assertEqual(assembly[engine]["hashes"][0]["content"], hashlib.sha256(b"engine").hexdigest())
            self.assertEqual(assembly["app.js"]["properties"][0]["value"], "embedded-ui")
            self.assertEqual(inventory["dependencies"], [
                {"ref": f"payload:{engine}", "dependsOn": ["loader:aarch64-linux-android:libc.so"]},
            ])
            components = {component["name"]: component for component in inventory["components"]}
            self.assertNotIn("hashes", components["libc.so"])
            self.assertEqual(components["test-crate"]["purl"], "pkg:cargo/test-crate@1.0.0")
            self.assertEqual(components["test-crate"]["hashes"][0]["content"], "3" * 64)
            self.assertEqual(components["test-crate"]["properties"][0]["value"], "aarch64-linux-android")
            self.assertEqual(components["wbg-fixture"]["version"], "0.1.0")
            self.assertEqual(components["wbg-fixture"]["properties"][0]["value"],
                             "aarch64-linux-android,x86_64-linux-android")

            linux = root / "test.tar.gz"
            linux.write_bytes(b"Linux package fixture")
            launcher = "bin/wobbegong"
            libc = "libc.so.6"
            linux_sbom = write_sbom(linux, linux.name, REVISION, {"x86_64-unknown-linux-gnu": packages},
                                    root=root, ui_assets={}, payload={launcher: b"elf"},
                                    native_imports={launcher: ("x86_64-unknown-linux-gnu", [libc])},
                                    linux_abis={launcher: LinuxAbi("/lib64/ld-linux-x86-64.so.2", [libc],
                                                                  {libc: ["GLIBC_2.34"]})})
            linux_inventory = json.loads(linux_sbom.read_text())
            launcher_record, = linux_inventory["metadata"]["component"]["components"]
            properties = {item["name"]: item["value"] for item in launcher_record["properties"]}
            self.assertEqual(properties["wobbegong:elf-interpreter"], "ld-linux-x86-64.so.2")
            self.assertEqual(properties["wobbegong:elf-symbol-versions:libc.so.6"], "GLIBC_2.34")
            external, = [entry for entry in linux_inventory["components"] if entry["name"] == libc]
            self.assertNotIn("version", external)

            publisher = generate_key(root / "publisher")
            manifest = write_manifest(root, REVISION, [artifact, sbom])
            sign_manifest(manifest, publisher)
            signature = manifest.with_name(manifest.name + ".sig")
            self.assertEqual(package_manifest.verify_package(sbom, manifest, signature,
                                                             publisher.with_suffix(".pub"), REVISION), REVISION)
            sbom.write_bytes(sbom.read_bytes().replace(b"incomplete", b"unreviewed"))
            with self.assertRaisesRegex(ValueError, "checksum differs"):
                package_manifest.verify_package(sbom, manifest, signature,
                                                publisher.with_suffix(".pub"), REVISION)

    @unittest.skipUnless(platform.system() == "Linux", "source packet verification requires Linux")
    def test_candidate_review_requires_matching_source_package_and_inventory(self):
        import security_review_packet

        with tempfile.TemporaryDirectory(prefix="wbg-review-candidate-") as directory:
            root = Path(directory)
            repo = root / "source-fixture"
            repo.mkdir()
            for relative in security_review_packet.REQUIRED_FILES:
                path = repo / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("synthetic source only\n", encoding="utf-8")
            cargo_manifest = repo / "Cargo.toml"
            cargo_manifest.write_text(
                '[workspace.package]\nversion = "0.1.0"\n'
                '[package]\nname = "candidate-fixture"\nversion.workspace = true\n'
            )
            (repo / "Cargo.lock").write_text("version = 4\npackage = []\n")
            (repo / security_review_packet.SOURCE_LIST).write_text(json.dumps({
                "schema": security_review_packet.SOURCE_SCHEMA,
                "files": sorted(security_review_packet.REQUIRED_FILES),
            }))
            packet = root / "packet"
            with patch.object(security_review_packet, "_git_state", return_value={
                "head": REVISION, "worktree_dirty": False,
            }):
                snapshot = security_review_packet.create_packet(repo, packet)["snapshot_sha256"]

            artifact = root / "linux.tar.gz"
            artifact.write_bytes(b"review candidate fixture")
            builds = {"x86_64-unknown-linux-gnu": {"fixture": cargo_manifest}}
            inventory = write_sbom(artifact, artifact.name, REVISION, builds, root=repo,
                                   ui_assets={}, payload={}, native_imports={})
            original_inventory = inventory.read_bytes()
            publisher = generate_key(root / "publisher")
            manifest = root / package_manifest.MANIFEST_NAME
            signature = manifest.with_name(manifest.name + ".sig")

            def sign_candidate(commit=REVISION):
                manifest.unlink(missing_ok=True)
                signature.unlink(missing_ok=True)
                sign_manifest(write_manifest(root, commit, [artifact, inventory]), publisher)

            def verify_candidate(digest=snapshot, *extra):
                return subprocess.run(
                    [sys.executable, "-B", SCRIPT, artifact, "--public-key", publisher.with_suffix(".pub"),
                     "--commit", REVISION, "--review-packet", packet, "--review-snapshot", digest, *extra],
                    check=False, capture_output=True, text=True, timeout=10,
                )

            sign_candidate()
            result = verify_candidate()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [
                f"SOURCE_COMMIT={REVISION}", f"SNAPSHOT_SHA256={snapshot}",
                f"PACKAGE_SHA256={hashlib.sha256(artifact.read_bytes()).hexdigest()}",
                f"INVENTORY_SHA256={hashlib.sha256(original_inventory).hexdigest()}",
                "REVIEW_STATUS=UNREVIEWED",
            ])

            result = verify_candidate("0" * 64)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("source review packet does not match", result.stderr)
            result = verify_candidate(snapshot, "--install-linux")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("package verification mode", result.stderr)

            inventory.write_bytes(original_inventory + b"\n")
            result = verify_candidate()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("inventory differs from the signed manifest", result.stderr)

            wrong_subject = json.loads(original_inventory)
            wrong_subject["metadata"]["component"]["hashes"][0]["content"] = "0" * 64
            inventory.write_text(json.dumps(wrong_subject))
            sign_candidate()
            result = verify_candidate()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("inventory does not identify the same package", result.stderr)

            inventory.write_bytes(original_inventory)
            sign_candidate("3" * 40)
            result = verify_candidate()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("signed source commit differs", result.stderr)

    def test_accept_only_pinned_signature_commit_name_and_bytes(self):
        with tempfile.TemporaryDirectory(prefix="wbg-package-check-") as directory:
            root = Path(directory)
            output = root / "download"
            output.mkdir()
            packages = [output / name for name in ("linux.tar.gz", "windows.zip", "android.apk")]
            for artifact in packages:
                artifact.write_bytes(b"disposable package fixture")
            manifest = write_manifest(output, REVISION, packages)
            signed_bytes = manifest.read_bytes()

            publisher = generate_key(root / "publisher")
            other = generate_key(root / "other")
            sign_manifest(manifest, publisher)

            def verify(artifact, key=publisher, commit=REVISION):
                return subprocess.run(
                    [sys.executable, SCRIPT, "--public-key", key.with_suffix(".pub"),
                     "--commit", commit, artifact],
                    check=False, capture_output=True, text=True, timeout=10,
                )

            for artifact in packages:
                result = verify(artifact)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(REVISION, result.stdout)

            artifact = packages[0]
            result = verify(artifact, key=other)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pinned publisher key", result.stderr)
            result = verify(artifact, commit="1" * 40)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("expected commit", result.stderr)

            renamed = output / "unlisted.tar.gz"
            renamed.write_bytes(artifact.read_bytes())
            result = verify(renamed)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("filename is absent", result.stderr)

            manifest.write_bytes(signed_bytes + b" ")
            result = verify(artifact)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("manifest signature", result.stderr)
            manifest.write_bytes(signed_bytes)

            contents = artifact.read_bytes()
            artifact.write_bytes(b"X" + contents[1:])
            result = verify(artifact)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("package checksum", result.stderr)

    def test_verifier_uses_only_the_pinned_key_directory_for_revocations(self):
        with tempfile.TemporaryDirectory(prefix="wbg-revoked-publisher-") as directory:
            root = Path(directory)
            trust = root / "local trust"
            trust.mkdir()
            old = generate_key(trust / "retired-publisher")
            replacement = generate_key(trust / "replacement-publisher")

            def package_signed_by(publisher):
                release = root / publisher.name
                release.mkdir()
                artifact = release / "wobbegong.zip"
                artifact.write_bytes(b"signed package fixture")
                manifest = write_manifest(release, REVISION, [artifact])
                sign_manifest(manifest, publisher)
                return artifact, manifest, manifest.with_suffix(".json.sig"), publisher.with_suffix(".pub"), REVISION

            retired = package_signed_by(old)
            current = package_signed_by(replacement)
            revoke_publisher(retired[0].with_name(package_manifest.REVOCATIONS_NAME), old)
            self.assertEqual(package_manifest.verify_package(*retired), REVISION)

            local_list = trust / package_manifest.REVOCATIONS_NAME
            revoke_publisher(local_list, old)
            with self.assertRaisesRegex(ValueError, "local revocation list"):
                package_manifest.verify_package(*retired)
            self.assertEqual(package_manifest.verify_package(*current), REVISION)

            local_list.write_bytes(old.with_suffix(".pub").read_bytes())
            with self.assertRaisesRegex(ValueError, "must be an OpenSSH KRL"):
                package_manifest.verify_package(*current)
            local_list.write_bytes(package_manifest.OPENSSH_KRL_MAGIC)
            with self.assertRaisesRegex(ValueError, "local revocation list"):
                package_manifest.verify_package(*current)

    def test_enrolled_revocations_require_a_fresh_signature_and_pinned_version(self):
        with tempfile.TemporaryDirectory(prefix="wbg-signed-revocations-") as directory:
            root = Path(directory)
            trust = root / "trust"
            trust.mkdir()
            publisher = generate_key(trust / "publisher")
            retired = generate_key(trust / "retired")
            authority = generate_key(root / "authority")
            publisher_key = publisher.with_suffix(".pub")
            authority_key = authority.with_suffix(".pub")
            artifact = root / "wobbegong.zip"
            artifact.write_bytes(b"signed package fixture")
            manifest = write_manifest(root, REVISION, [artifact])
            sign_manifest(manifest, publisher)
            signature = manifest.with_suffix(".json.sig")

            policy_path = trust / package_manifest.REVOCATION_POLICY_NAME
            settings = {"authority_key": authority_key.read_text().strip(), "minimum_version": 2}
            policy_path.write_text(json.dumps(settings), encoding="utf-8")
            krl = trust / package_manifest.REVOCATIONS_NAME
            krl_signature = krl.with_suffix(".krl.sig")

            def verify():
                return package_manifest.verify_package(artifact, manifest, signature, publisher_key, REVISION)

            def issue(version):
                output = root / f"revocations-{version}.krl"
                subprocess.run(
                    [system_ssh_keygen(), "-k", "-z", str(version), "-f", output, retired.with_suffix(".pub")],
                    check=True, capture_output=True, timeout=5,
                )
                sign_manifest(output, authority, package_manifest.REVOCATION_NAMESPACE)
                krl.write_bytes(output.read_bytes())
                krl_signature.write_bytes(output.with_suffix(".krl.sig").read_bytes())

            with self.assertRaisesRegex(ValueError, "requires a signed publisher revocation list"):
                verify()
            issue(1)
            with self.assertRaisesRegex(ValueError, "below the pinned minimum"):
                verify()
            issue(2)
            self.assertEqual(verify(), REVISION)

            contents = krl.read_bytes()
            generated = struct.unpack_from(">Q", contents, 20)[0]
            for now, error in [
                (generated + package_manifest.MAX_REVOCATION_AGE_SECONDS + 1, "expired"),
                (generated - package_manifest.MAX_REVOCATION_CLOCK_SKEW_SECONDS - 1, "dated in the future"),
            ]:
                with self.subTest(error=error), patch.object(package_manifest.time, "time", return_value=now):
                    with self.assertRaisesRegex(ValueError, error):
                        verify()

            krl.write_bytes(contents + b"\0")
            with self.assertRaisesRegex(ValueError, "revocation list signature"):
                verify()
            krl.write_bytes(contents)
            signature.unlink()
            sign_manifest(manifest, retired)
            with self.assertRaisesRegex(ValueError, "local revocation list"):
                package_manifest.verify_package(artifact, manifest, signature, retired.with_suffix(".pub"), REVISION)
            signature.unlink()
            sign_manifest(manifest, publisher)

            settings["authority_key"] = publisher_key.read_text().strip()
            policy_path.write_text(json.dumps(settings), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "separate key"):
                verify()
            settings["authority_key"] = authority_key.read_text().strip()
            policy_path.write_text(json.dumps(settings), encoding="utf-8")
            krl_signature.unlink()
            with self.assertRaisesRegex(ValueError, "revocation signature must be a regular file"):
                verify()

    def test_first_revocation_enrollment_requires_a_trusted_policy_and_valid_list(self):
        with tempfile.TemporaryDirectory(prefix="wbg-revocation-enrollment-") as directory:
            root = Path(directory)
            trust = root / "trust"
            trust.mkdir()
            publisher = generate_key(trust / "publisher")
            publisher_key = publisher.with_suffix(".pub")
            authority = generate_key(root / "authority")
            authority_key = authority.with_suffix(".pub").read_text().strip()
            initial = root / "independent-policy.json"
            installed = trust / package_manifest.REVOCATION_POLICY_NAME
            krl = root / "publisher.krl"
            detached = krl.with_suffix(".krl.sig")
            subprocess.run([system_ssh_keygen(), "-k", "-z", "3", "-f", krl, publisher_key],
                           check=True, capture_output=True, timeout=5)

            def enroll():
                return subprocess.run([sys.executable, SCRIPT, "--enroll-revocations", "--policy", initial,
                                       "--public-key", publisher_key, krl],
                                      capture_output=True, text=True, timeout=10)

            policy = {"authority_key": authority_key, "minimum_version": 3}
            initial.write_text(json.dumps(policy), encoding="utf-8")
            sign_manifest(krl, publisher, package_manifest.REVOCATION_NAMESPACE)
            refused = enroll()
            self.assertEqual(refused.returncode, 1)
            self.assertIn("signature did not verify", refused.stderr)
            self.assertFalse(installed.exists())

            detached.unlink()
            sign_manifest(krl, authority, package_manifest.REVOCATION_NAMESPACE)
            initial.write_text(json.dumps(dict(policy, minimum_version=4)), encoding="utf-8")
            refused = enroll()
            self.assertEqual(refused.returncode, 1)
            self.assertIn("below the pinned minimum version", refused.stderr)
            self.assertFalse(installed.exists())

            initial.write_text(json.dumps(dict(policy, accepted={})), encoding="utf-8")
            refused = enroll()
            self.assertEqual(refused.returncode, 1)
            self.assertIn("initial policy must contain only", refused.stderr)
            self.assertFalse(installed.exists())

            initial.write_text(json.dumps(policy), encoding="utf-8")
            accepted = enroll()
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertIn("version 3", accepted.stdout)
            enrolled = installed.read_bytes()
            self.assertEqual(json.loads(enrolled)["minimum_version"], 3)
            self.assertEqual(json.loads(enrolled)["authority_key"], authority_key)
            self.assertTrue(json.loads(enrolled)["accepted"]["signature"])

            initial.write_text(json.dumps(dict(policy, minimum_version=1)), encoding="utf-8")
            refused = enroll()
            self.assertEqual(refused.returncode, 1)
            self.assertIn("already enrolled", refused.stderr)
            self.assertEqual(installed.read_bytes(), enrolled)

            artifact = root / "package.zip"
            artifact.write_bytes(b"signed package fixture")
            manifest = write_manifest(root, REVISION, [artifact])
            sign_manifest(manifest, publisher)
            krl.unlink()
            detached.unlink()
            with self.assertRaisesRegex(ValueError, "local revocation list"):
                package_manifest.verify_package(artifact, manifest, manifest.with_suffix(".json.sig"),
                                                publisher_key, REVISION)

    def test_signed_revocation_updates_advance_the_local_floor_atomically(self):
        with tempfile.TemporaryDirectory(prefix="wbg-revocation-update-") as directory:
            root = Path(directory)
            trust = root / "trust"
            trust.mkdir()
            publisher = generate_key(trust / "publisher")
            publisher_key = publisher.with_suffix(".pub")
            authority = generate_key(root / "authority")
            other_publisher = generate_key(root / "other")
            policy_path = trust / package_manifest.REVOCATION_POLICY_NAME
            authority_key = authority.with_suffix(".pub").read_text().strip()
            policy_path.write_text(json.dumps({"authority_key": authority_key, "minimum_version": 1}),
                                   encoding="utf-8")
            artifact = root / "package.zip"
            artifact.write_bytes(b"signed package fixture")
            manifest = write_manifest(root, REVISION, [artifact])
            sign_manifest(manifest, publisher)

            def publish(name, version, revoked, *, malformed=False):
                krl = root / f"{name}.krl"
                subprocess.run([system_ssh_keygen(), "-k", "-z", str(version), "-f", krl,
                                revoked.with_suffix(".pub")], check=True, capture_output=True, timeout=5)
                if malformed:
                    krl.write_bytes(krl.read_bytes() + b"\x01")
                sign_manifest(krl, authority, package_manifest.REVOCATION_NAMESPACE)
                return krl

            def command(krl):
                return [sys.executable, SCRIPT, "--update-revocations", "--public-key", publisher_key, krl]

            def update(krl):
                return subprocess.run(command(krl), capture_output=True, text=True, timeout=10)

            def verify():
                return package_manifest.verify_package(artifact, manifest, manifest.with_suffix(".json.sig"),
                                                       publisher_key, REVISION)

            legacy = publish("legacy", 2, other_publisher)
            local_krl = trust / package_manifest.REVOCATIONS_NAME
            local_krl.write_bytes(legacy.read_bytes())
            local_sig = local_krl.with_suffix(".krl.sig")
            local_sig.write_bytes(legacy.with_suffix(".krl.sig").read_bytes())
            self.assertEqual(verify(), REVISION)
            initial_policy = policy_path.read_bytes()
            older = publish("older", 1, other_publisher)
            self.assertIn("older than the installed version", update(older).stderr)
            self.assertEqual(policy_path.read_bytes(), initial_policy)

            current = publish("current", 3, publisher)
            result = update(current)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("version 3", result.stdout)
            self.assertEqual(update(current).returncode, 0)
            accepted = policy_path.read_bytes()
            self.assertEqual(json.loads(accepted)["minimum_version"], 3)
            self.assertEqual(json.loads(accepted)["authority_key"], authority_key)
            with self.assertRaisesRegex(ValueError, "local revocation list"):
                verify()
            local_krl.unlink()
            local_sig.unlink()
            with self.assertRaisesRegex(ValueError, "local revocation list"):
                verify()

            conflicting = publish("conflicting", 3, other_publisher)
            malformed = publish("malformed", 4, publisher, malformed=True)
            altered = publish("altered", 4, publisher)
            altered.write_bytes(altered.read_bytes() + b"\0")
            for candidate, reason in [(legacy, "below the pinned minimum"),
                                      (conflicting, "same version"),
                                      (malformed, "OpenSSH could not read"),
                                      (altered, "revocation list signature")]:
                with self.subTest(candidate=candidate.name):
                    refused = update(candidate)
                    self.assertEqual(refused.returncode, 1)
                    self.assertIn(reason, refused.stderr)
                    self.assertEqual(policy_path.read_bytes(), accepted)

            next_krl = publish("next", 4, publisher)
            latest = publish("latest", 5, publisher)
            with subprocess.Popen(command(next_krl), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as next_update:
                result = update(latest)
                next_update.communicate(timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(policy_path.read_bytes())["minimum_version"], 5)
            with self.assertRaisesRegex(ValueError, "local revocation list"):
                verify()

    @unittest.skipUnless(platform.system() == "Linux", "Linux source installer")
    def test_source_installer_manages_only_its_programs(self):
        with tempfile.TemporaryDirectory(prefix="wbg-source-installer-") as directory:
            root = Path(directory)
            home = root / "test home"
            legacy_tool = home / ".local/bin/wbg"
            legacy_tool.parent.mkdir(parents=True)
            legacy_tool.write_bytes(b"an existing executable")
            vault = home / ".local/share/wobbegong-secure/vault.db"
            vault.parent.mkdir(parents=True)
            vault.write_bytes(b"an existing vault")
            target = root / "build target"
            binaries = target / "reported executables"
            binaries.mkdir(parents=True)
            build_events = []
            for name in ("wobbegong", "wbgd", "wbg"):
                program = binaries / name
                program.write_text('#!/bin/sh\n[ "$1" = "--version" ]\n', encoding="ascii")
                build_events.append(json.dumps({
                    "reason": "compiler-artifact", "target": {"name": name},
                    "executable": str(program),
                }))
            (target / "artifacts.jsonl").write_text("\n".join(build_events), encoding="ascii")
            cargo = root / "cargo"
            cargo.write_text(
                '#!/bin/sh\n'
                'test "$*" = "build --locked -p wbg-daemon --bins --target-dir $CARGO_TARGET_DIR'
                ' --message-format=json-render-diagnostics" || exit 9\n'
                '[ "${WBG_TEST_CARGO_FAILURE:-0}" = 0 ] || exit 17\n'
                'cat "$CARGO_TARGET_DIR/artifacts.jsonl"\n',
                encoding="ascii",
            )
            cargo.chmod(0o755)
            for name in (
                "awk", "cat", "dirname", "flock", "install", "mkdir", "mktemp", "mv",
                "rm", "rmdir", "sha256sum", "timeout",
            ):
                command = shutil.which(name)
                self.assertIsNotNone(command, f"source installer needs {name}")
                (root / name).symlink_to(command)
            (root / "python3").symlink_to(sys.executable)
            cargo_home = root / "cargo home"
            env = {
                **os.environ, "HOME": str(home), "PATH": str(root),
                "CARGO_HOME": str(cargo_home),
                "CARGO_TARGET_DIR": str(target), "WBG_INSTALL_PREFIX": "",
            }
            cmd = [sys.executable, SCRIPT.with_name("install_linux.py")]

            result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            installed = home / ".local/wobbegong-secure-private/bin"
            for program in binaries.iterdir():
                self.assertEqual((installed / program.name).read_bytes(), program.read_bytes())
                self.assertTrue(os.access(installed / program.name, os.X_OK))

            rustup = cargo_home / "bin/rustup"
            rustup.parent.mkdir(parents=True)
            rustup.write_text(
                '#!/bin/sh\n'
                '[ "$*" = "which cargo" ] && [ -f rust-toolchain.toml ] || exit 19\n'
                'printf "%s\\n" "$WBG_TEST_TOOLCHAIN/cargo"\n',
                encoding="ascii",
            )
            rustup.chmod(0o755)
            toolchain = cargo_home / "pinned toolchain"
            toolchain.mkdir()
            rustc = toolchain / "rustc"
            rustc.write_text('#!/bin/sh\nexit 0\n', encoding="ascii")
            rustc.chmod(0o755)
            pinned_cargo = toolchain / "cargo"
            pinned_cargo.write_text(
                '#!/bin/sh\n'
                'test "$(command -v rustc)" = "$WBG_TEST_TOOLCHAIN/rustc" || exit 21\n'
                + cargo.read_text(encoding="ascii").split("\n", 1)[1],
                encoding="ascii",
            )
            pinned_cargo.chmod(0o755)
            cargo.write_text('#!/bin/sh\nexit 23\n', encoding="ascii")
            env["WBG_TEST_TOOLCHAIN"] = str(toolchain)
            result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)

            (binaries / "wbg").write_bytes(b"a partial build")
            env["WBG_TEST_CARGO_FAILURE"] = "1"
            result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 17, result.stderr)
            self.assertEqual((installed / "wbg").read_bytes(), b'#!/bin/sh\n[ "$1" = "--version" ]\n')
            self.assertEqual(list(target.glob("wbg-source-install-*")), [])

            result = subprocess.run(
                [*cmd, "--uninstall"], env=env, capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(installed.parent.exists())
            self.assertEqual(legacy_tool.read_bytes(), b"an existing executable")
            self.assertEqual(vault.read_bytes(), b"an existing vault")

    @unittest.skipUnless(platform.system() == "Linux", "Linux native tools installer")
    def test_native_profile_tools_upgrade_the_recovery_layout(self):
        recovery = (
            "wobbegong-native-profile-launcher", "wobbegong-encrypted-profile-client", "wobbegong-device-recovery",
        )
        profile = (*recovery, "wobbegong-authentication-ceremony-host", "wobbegong-authentication-prompt",
                   "wobbegong-native-authentication-worker", "wobbegong-client-exec-evidence",
                   "wobbegong-native-attempt-service")
        with tempfile.TemporaryDirectory(prefix="wbg-native-profile-tools-") as directory:
            root = Path(directory)
            prefix = root / 'installed "$profile" %f \\ programs'
            vault = root / "vault.db"
            vault.write_bytes(b"existing vault")
            env = {**os.environ, "HOME": str(root), "WBG_NATIVE_RECOVERY_PREFIX": str(prefix),
                   "XDG_DATA_HOME": str(root / "data"), "CARGO_TARGET_DIR": str(root)}
            menu = root / "data/applications/org.wobbegong.NativeProfileRecovery.desktop"
            setup = menu.with_name("org.wobbegong.NativeProfileSetup.desktop")
            opening = menu.with_name("org.wobbegong.NativeProfileOpen.desktop")

            def installer(label, names):
                stage = root / label
                (stage / "bin").mkdir(parents=True)
                shutil.copyfile(LINUX_INSTALLER, stage / "install.sh")
                checksums = []
                for name in names:
                    data = f'#!/bin/sh\n# {label}\n[ "$1" = "--help" ]\n'.encode("ascii")
                    (stage / "bin" / name).write_bytes(data)
                    checksums.append(f"{hashlib.sha256(data).hexdigest()}  bin/{name}\n")
                (stage / "SHA256SUMS").write_text("".join(checksums), encoding="ascii")
                return ["/bin/sh", stage / "install.sh", f"--native-{label}-tools"]

            def run(command, *args):
                return subprocess.run([*command, *args], env=env, capture_output=True, text=True, timeout=5)

            def source_install(label, *args):
                flag = f"--native-{label}-tools"
                binaries = {name: root / label / "bin" / name
                            for name in install_linux.NATIVE_PROGRAMS_BY_OPTION[flag]}
                with patch.dict(os.environ, env), patch.object(sys, "argv", ["install_linux.py", flag, *args]), \
                        patch.object(install_linux, "build_programs", return_value=binaries):
                    return install_linux.main()

            recovery_install = installer("recovery", recovery)
            profile_install = installer("profile", profile)
            self.assertEqual(run(recovery_install).returncode, 0)
            self.assertFalse(menu.exists())
            self.assertEqual(source_install("recovery", "--recovery-menu"), 0)
            self.assertFalse(setup.exists())
            self.assertFalse(opening.exists())
            original = menu.read_text()
            self.assertIn("Terminal=true\n", original)
            self.assertEqual([line for line in original.splitlines() if line.startswith("Exec=")], [
                rf'Exec="{root}/installed \\"\\$profile\\" %%f \\\\ programs/bin/wobbegong-device-recovery" desktop-select',
            ])
            self.assertNotIn("--trust", original)
            renderer = prefix / "bin" / "wobbegong-encrypted-profile-client"
            self.assertIn(b"# recovery", renderer.read_bytes())
            unrelated = prefix / "bin" / "unrelated"
            unrelated.write_bytes(b"unrelated program")
            self.assertNotEqual(run(profile_install).returncode, 0)
            self.assertEqual(unrelated.read_bytes(), b"unrelated program")
            self.assertIn(b"# recovery", renderer.read_bytes())
            unrelated.unlink()

            setup.write_text("unrelated shortcut")
            with self.assertRaisesRegex(ValueError, "existing setup menu"):
                source_install("profile", "--recovery-menu")
            self.assertEqual(setup.read_text(), "unrelated shortcut")
            self.assertIn(b"# recovery", renderer.read_bytes())
            setup.unlink()
            self.assertEqual(source_install("profile", "--recovery-menu"), 0)
            self.assertEqual(menu.read_text(), original)
            entry = setup.read_text()
            self.assertIn("Name=Wobbegong Native Profile Setup\n", entry)
            self.assertIn("Terminal=true\n", entry)
            self.assertEqual([line for line in entry.splitlines() if line.startswith("Exec=")], [
                rf'Exec="{root}/installed \\"\\$profile\\" %%f \\\\ programs/bin/wobbegong-native-profile-launcher" setup-first-device',
            ])
            self.assertNotIn("--trust", entry)
            launch = opening.read_text()
            self.assertIn("Name=Wobbegong Native Profile\n", launch)
            self.assertIn("Terminal=true\n", launch)
            self.assertEqual([line for line in launch.splitlines() if line.startswith("Exec=")], [
                line.replace(" setup-first-device", " open-profile")
                for line in entry.splitlines() if line.startswith("Exec=")
            ])
            self.assertNotIn("--trust", launch)
            self.assertEqual({path.name for path in (prefix / "bin").iterdir()}, set(profile))
            self.assertIn(b"# profile", renderer.read_bytes())
            self.assertNotEqual(run(recovery_install).returncode, 0)
            self.assertIn(b"# profile", renderer.read_bytes())
            self.assertEqual(source_install("profile", "--uninstall"), 0)
            self.assertFalse(menu.exists())
            self.assertFalse(setup.exists())
            self.assertFalse(opening.exists())
            self.assertEqual(source_install("profile", "--recovery-menu"), 0)
            setup.write_text("modified setup")
            opening.write_text("modified open")
            self.assertEqual(source_install("profile", "--uninstall"), 0)
            self.assertFalse(menu.exists())
            self.assertEqual(setup.read_text(), "modified setup")
            self.assertEqual(opening.read_text(), "modified open")
            setup.unlink()
            menu.write_text("custom shortcut")
            with self.assertRaisesRegex(ValueError, "existing recovery menu"):
                source_install("recovery", "--recovery-menu")
            self.assertEqual(source_install("recovery", "--uninstall"), 0)
            self.assertEqual(menu.read_text(), "custom shortcut")
            menu.unlink()
            menu.symlink_to(vault)
            with self.assertRaises(OSError):
                source_install("recovery", "--recovery-menu")
            self.assertTrue(menu.is_symlink())
            self.assertFalse(prefix.exists())
            self.assertEqual(vault.read_bytes(), b"existing vault")

    @unittest.skipUnless(platform.system() == "Linux", "Linux package installer")
    def test_signed_native_profile_archive_installs_only_expected_tools(self):
        self.assertEqual(package_manifest.NATIVE_PROFILE_PROGRAMS, install_linux.NATIVE_PROFILE_PROGRAMS)
        with tempfile.TemporaryDirectory(prefix="wbg-signed-native-install-") as directory:
            root = Path(directory)
            publisher = generate_key(root / "publisher")
            prefix = root / "native programs"
            archive_root = f"wobbegong-native-profile-private-{REVISION[:12]}-linux-{platform.machine()}"
            programs = {
                f"bin/{name}": b"#!/bin/sh\nexit 0\n"
                for name in package_manifest.NATIVE_PROFILE_PROGRAMS
            }
            checksums = "".join(
                f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in programs.items()
            )
            files = {**programs, "install.sh": LINUX_INSTALLER.read_bytes(),
                     "SHA256SUMS": checksums.encode("ascii"),
                     "wobbegong-revocation-receiver@.service": b"[Unit]\n"}

            def make_package(label, members):
                output = root / label
                output.mkdir()
                artifact = output / f"{archive_root}.tar.gz"
                with tarfile.open(artifact, "w:gz") as tar:
                    for name, data in members.items():
                        entry = tarfile.TarInfo(f"{archive_root}/{name}")
                        entry.size = len(data)
                        tar.addfile(entry, io.BytesIO(data))
                return artifact, write_manifest(output, REVISION, [artifact])

            def install(artifact, mode="--install-native-profile"):
                return subprocess.run(
                    [sys.executable, SCRIPT, mode, "--public-key", publisher.with_suffix(".pub"),
                     "--commit", REVISION, artifact],
                    env={**os.environ, "WBG_NATIVE_RECOVERY_PREFIX": str(prefix)},
                    cwd=root, check=False, capture_output=True, text=True, timeout=10,
                )

            artifact, manifest = make_package("good", files)
            self.assertNotEqual(install(artifact).returncode, 0)
            self.assertFalse(prefix.exists())
            sign_manifest(manifest, publisher)
            self.assertNotEqual(install(artifact, "--install-linux").returncode, 0)
            self.assertFalse(prefix.exists())
            result = install(artifact)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual({path.name for path in (prefix / "bin").iterdir()},
                             set(package_manifest.NATIVE_PROFILE_PROGRAMS))

            unexpected, unexpected_manifest = make_package("unexpected", {
                **files, "bin/unexpected": b"#!/bin/sh\nexit 0\n",
            })
            sign_manifest(unexpected_manifest, publisher)
            result = install(unexpected)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unexpected archive member", result.stderr)
            self.assertEqual({path.name for path in (prefix / "bin").iterdir()},
                             set(package_manifest.NATIVE_PROFILE_PROGRAMS))

    @unittest.skipUnless(platform.system() == "Linux", "Linux package installer")
    def test_install_runs_only_after_signature_bytes_and_layout_are_checked(self):
        import fcntl

        with tempfile.TemporaryDirectory(prefix="wbg-signed-install-") as directory:
            root = Path(directory)
            publisher = generate_key(root / "publisher")
            prefix = root / "private programs"
            archive_root = f"wobbegong-secure-private-{REVISION[:12]}-linux-{platform.machine()}"
            programs = {
                f"bin/{name}": (
                    "#!/bin/sh\n"
                    '[ "$1" = "--version" ] || exit 2\n'
                    f"printf '%s\\n' '{name} fixture'\n"
                ).encode("ascii")
                for name in ("wobbegong", "wbgd")
            }
            programs["bin/wbg"] = (
                b"#!/bin/sh\n"
                b'if [ "$1" = "--version" ]; then printf \'wbg fixture\\n\'; exit 0; fi\n'
                b'if [ "$*" = "vault list --selected" ]; then\n'
                b'  exec python3 - "${WBG_TEST_DISCOVERED_VAULT:-$HOME/.local/share/wobbegong-secure}" <<\'PY\'\n'
                b'import json, sys\n'
                b'from pathlib import Path\n'
                b'path = Path(sys.argv[1]).absolute()\n'
                b'db, salt = (path / "vault.db").is_file(), (path / "vault.salt").is_file()\n'
                b'status = "found" if db and salt else "invalid" if db or salt else "missing"\n'
                b'print(json.dumps({"vaults": [{"data_dir": str(path), "vault_status": status}]}))\n'
                b'PY\n'
                b'fi\n'
                b'[ "$1:$3:$4" = "--data-dir:vault:list" ] || exit 2\n'
                b'status=invalid\n'
                b'if [ -f "$2/vault.db" ] && [ -f "$2/vault.salt" ]; then status=found; fi\n'
                b'printf \'{"vaults":[{"vault_status":"%s"}]}\\n\' "$status"\n'
            )
            checksums = "".join(
                f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in programs.items()
            )
            files = {**programs, "install.sh": LINUX_INSTALLER.read_bytes(),
                     "SHA256SUMS": checksums.encode("ascii")}

            def make_package(name, members):
                output = root / name
                output.mkdir()
                artifact = output / f"{archive_root}.tar.gz"
                with tarfile.open(artifact, "w:gz") as tar:
                    for member, data in members.items():
                        entry = tarfile.TarInfo(f"{archive_root}/{member}")
                        entry.size = len(data)
                        tar.addfile(entry, io.BytesIO(data))
                return artifact, write_manifest(output, REVISION, [artifact])

            def install(artifact, mode="--install-linux", env=None, data_dir=None):
                extra = ["--data-dir", data_dir] if data_dir is not None else []
                return subprocess.run(
                    [sys.executable, SCRIPT, mode, *extra, "--public-key",
                     publisher.with_suffix(".pub"), "--commit", REVISION, artifact],
                    env=env if env is not None else {**os.environ, "WBG_INSTALL_PREFIX": str(prefix)},
                    cwd=root, check=False, capture_output=True, text=True, timeout=10,
                )

            artifact, manifest = make_package("good", files)
            self.assertNotEqual(install(artifact).returncode, 0)
            self.assertFalse(prefix.exists())

            sign_manifest(manifest, publisher)
            approved = artifact.read_bytes()
            artifact.write_bytes(b"X" + approved[1:])
            result = install(artifact)
            self.assertIn("package checksum", result.stderr)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(prefix.exists())
            artifact.write_bytes(approved)

            incomplete = {name: data for name, data in files.items() if name != "SHA256SUMS"}
            malformed, malformed_manifest = make_package("incomplete", incomplete)
            sign_manifest(malformed_manifest, publisher)
            result = install(malformed)
            self.assertIn("missing installer files", result.stderr)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(prefix.exists())

            revocations = root / package_manifest.REVOCATIONS_NAME
            revoke_publisher(revocations, publisher)
            result = install(artifact)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("local revocation list", result.stderr)
            self.assertFalse(prefix.exists())
            revocations.unlink()

            result = install(artifact)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(REVISION, result.stdout)
            for name, data in programs.items():
                self.assertEqual((prefix / name).read_bytes(), data)

            incompatible = b"#!/bin/sh\nprintf 'Missing fixture runtime library\\n' >&2\nexit 127\n"
            incompatible_checksums = checksums.replace(
                hashlib.sha256(programs["bin/wbgd"]).hexdigest(),
                hashlib.sha256(incompatible).hexdigest(),
            )
            broken_archive, broken_manifest = make_package("incompatible", {
                **files, "bin/wbgd": incompatible, "SHA256SUMS": incompatible_checksums.encode(),
            })
            sign_manifest(broken_manifest, publisher)
            result = install(broken_archive)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Missing fixture runtime library", result.stderr)
            self.assertIn("wbgd could not start on this machine", result.stderr)
            for name, data in programs.items():
                self.assertEqual((prefix / name).read_bytes(), data)
            self.assertEqual(list(root.glob(".wobbegong-install.*")), [])

            fixture_bin = root / "fixture-bin"
            fixture_bin.mkdir()
            systemctl = fixture_bin / "systemctl"
            systemctl.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                "printf '%s\\n' \"$*\" >> \"$WBG_TEST_SYSTEMCTL_LOG\"\n"
                "case \"$2:${3:-}\" in\n"
                "  show:--property=FragmentPath)\n"
                "    if [ -f \"$WBG_TEST_UNIT_PATH\" ]; then printf '%s\\n' \"$WBG_TEST_UNIT_PATH\"; fi ;;\n"
                "  show:--property=Type) printf '%s\\n' \"$WBG_TEST_UNIT_TYPE\" ;;\n"
                "  show:--property=StatusText) printf '%s\\n' \"$WBG_TEST_STATUS_TEXT\" ;;\n"
                "  show:--property=DropInPaths) printf '%s\\n' \"${WBG_TEST_DROP_INS:-}\" ;;\n"
                "  daemon-reload:*)\n"
                "    unit_link=$(dirname \"$WBG_TEST_UNIT_PATH\")/default.target.wants/$(basename \"$WBG_TEST_UNIT_PATH\")\n"
                "    if [ \"${WBG_TEST_FAIL_STARTUP_RELOAD:-0}\" = 1 ] && [ -L \"$unit_link\" ]; then exit 1; fi\n"
                "    exit \"${WBG_TEST_RELOAD_EXIT:-0}\" ;;\n"
                "  show:--property=ActiveState) printf '%s\\n' \"${WBG_TEST_ACTIVE_STATE:-inactive}\" ;;\n"
                "  restart:*) exit \"${WBG_TEST_RESTART_EXIT:-0}\" ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            systemctl.chmod(0o755)
            service_name = package_manifest.LINUX_USER_SERVICE
            unit_bytes = LINUX_INSTALLER.with_name(service_name).read_bytes()
            service_home = root / "service home"
            service_config = root / "service config"
            installed_unit = service_config / "systemd/user" / service_name
            auto_start = installed_unit.parent / "default.target.wants" / service_name
            service_prefix = service_home / ".local/wobbegong-secure-private"
            vault_db = service_home / ".local/share/wobbegong-secure/vault.db"
            vault_db.parent.mkdir(parents=True)
            vault_db.write_bytes(b"existing vault fixture")
            discovered_vault = root / "discovered vault with spaces"
            discovered_vault.mkdir()
            (discovered_vault / "vault.db").write_bytes(b"desktop vault fixture")
            selection = service_config / "wobbegong/headless-vault.path"
            manager_log = root / "manager.log"
            service_url = "http://127.0.0.1:29457/"
            service_env = {**os.environ, "HOME": str(service_home),
                           "XDG_CONFIG_HOME": str(service_config),
                           "PATH": f"{fixture_bin}{os.pathsep}{os.environ['PATH']}",
                           "WBG_TEST_SYSTEMCTL_LOG": str(manager_log),
                           "WBG_TEST_UNIT_PATH": str(installed_unit),
                           "WBG_TEST_UNIT_TYPE": "notify",
                           "WBG_TEST_DISCOVERED_VAULT": discovered_vault.name,
                           "WBG_TEST_STATUS_TEXT": service_url,
                           "WBG_TEST_RESTART_EXIT": "0"}
            service_env.pop("WBG_INSTALL_PREFIX", None)

            service_archive, service_manifest = make_package("service", {**files, service_name: unit_bytes})
            result = install(service_archive, "--install-linux-service", service_env)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(service_prefix.exists())
            self.assertFalse(manager_log.exists())
            sign_manifest(service_manifest, publisher)
            result = install(artifact, "--install-linux-service", service_env)
            self.assertIn("missing installer files", result.stderr)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(service_prefix.exists())
            self.assertFalse(manager_log.exists())

            result = install(service_archive, "--install-linux-service", service_env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Choose a complete existing vault", result.stderr)
            self.assertFalse(service_prefix.exists())
            self.assertFalse(installed_unit.exists())
            self.assertFalse(selection.exists())
            manager_log.unlink()
            (discovered_vault / "vault.salt").write_bytes(b"desktop salt fixture")

            start_calls = [
                f"--user show --property=FragmentPath --value {service_name}",
                f"--user show --property=ActiveState --value {service_name}",
                "--user daemon-reload",
                f"--user show --property=FragmentPath --value {service_name}",
                f"--user show --property=Type --value {service_name}",
                f"--user restart {service_name}",
            ]
            expected_calls = [
                *start_calls,
                f"--user show --property=StatusText --value {service_name}",
            ]
            initial_calls = [*start_calls, "--user daemon-reload", expected_calls[-1]]
            last_unit = unit_bytes.replace(
                b' --service-vault-file "%E/wobbegong/headless-vault.path"', b""
            )
            legacy_unit = last_unit.replace(b"Type=notify\nTimeoutStartSec=30s\n", b"Type=exec\n")
            for expected_start_count in (1, 2, 3, 4):
                if expected_start_count == 2:
                    installed_unit.write_bytes(legacy_unit)
                    service_env["WBG_TEST_DISCOVERED_VAULT"] = str(vault_db.parent)
                if expected_start_count == 3:
                    installed_unit.write_bytes(last_unit)
                result = install(service_archive, "--install-linux-service", service_env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"Open {service_url}", result.stdout)
                self.assertIn("--service-vault ui access-code", result.stdout)
                self.assertNotIn(str(discovered_vault), result.stdout)
                self.assertEqual(selection.read_text(), f"{discovered_vault}\n")
                self.assertEqual(installed_unit.read_bytes(), unit_bytes)
                self.assertEqual(auto_start.resolve(strict=True), installed_unit)
                self.assertEqual(
                    manager_log.read_text().splitlines(),
                    initial_calls + expected_calls * (expected_start_count - 1),
                )
                for name, data in programs.items():
                    self.assertEqual((service_prefix / name).read_bytes(), data)
                self.assertEqual(vault_db.read_bytes(), b"existing vault fixture")

            manager_log.unlink()
            lock_fd = os.open(service_prefix.parent, os.O_RDONLY)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                result = install(service_archive, "--install-linux-service", service_env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Another installer is using this program directory", result.stderr)
                self.assertFalse(manager_log.exists())
            finally:
                os.close(lock_fd)

            selected = root / "moved vault 100%"
            selected.mkdir()
            result = install(service_archive, "--install-linux-service", service_env, selected)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Choose an existing service vault", result.stderr)
            self.assertEqual(selection.read_text(), f"{discovered_vault}\n")
            self.assertEqual(manager_log.read_text().splitlines(), expected_calls[:2])
            (selected / "vault.db").write_bytes(b"selected database fixture")
            (selected / "vault.salt").write_bytes(b"selected salt fixture")
            result = install(service_archive, "--install-linux-service", service_env, selected)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--service-vault ui access-code", result.stdout)
            self.assertNotIn(str(selected), result.stdout)
            self.assertEqual(selection.read_text(), f"{selected}\n")
            self.assertEqual(selection.stat().st_mode & 0o777, 0o600)
            invalid_status = "http://127.0.0.1:65536/"
            result = install(service_archive, "--install-linux-service", {
                **service_env, "WBG_TEST_STATUS_TEXT": invalid_status,
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--service-vault ui url", result.stdout)
            self.assertIn("--service-vault ui access-code", result.stdout)
            self.assertNotIn(invalid_status, result.stdout)
            self.assertEqual(selection.read_text(), f"{selected}\n")
            self.assertEqual((selected / "vault.db").read_bytes(), b"selected database fixture")

            next_program = programs["bin/wobbegong"].replace(b"wobbegong fixture", b"wobbegong replacement fixture")
            updated_checksums = checksums.replace(
                hashlib.sha256(programs["bin/wobbegong"]).hexdigest(),
                hashlib.sha256(next_program).hexdigest(),
            )
            next_archive, next_manifest = make_package("next", {
                **files, "bin/wobbegong": next_program, "SHA256SUMS": updated_checksums.encode(),
                service_name: unit_bytes,
            })
            sign_manifest(next_manifest, publisher)
            alternate = root / "second vault"
            alternate.mkdir()
            (alternate / "vault.db").write_bytes(b"alternate database fixture")
            (alternate / "vault.salt").write_bytes(b"alternate salt fixture")
            installed_unit.write_bytes(last_unit)
            manager_log.unlink()
            failed_start_env = {**service_env, "WBG_TEST_RESTART_EXIT": "1"}
            active_env = {**failed_start_env, "WBG_TEST_ACTIVE_STATE": "active"}
            result = install(next_archive, "--install-linux-service", active_env, alternate)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Wobbegong could not start", result.stderr)
            self.assertIn("Restored the programs and service configuration", result.stderr)
            self.assertNotIn("http://127.0.0.1:", result.stdout)
            self.assertEqual(manager_log.read_text().splitlines(), start_calls + [
                f"--user stop {service_name}",
                "--user daemon-reload",
                f"--user reset-failed {service_name}",
                f"--user start {service_name}",
            ])
            self.assertEqual((service_prefix / "bin/wobbegong").read_bytes(), programs["bin/wobbegong"])
            self.assertEqual(installed_unit.read_bytes(), last_unit)
            self.assertEqual(selection.read_text(), f"{selected}\n")
            self.assertEqual((alternate / "vault.db").read_bytes(), b"alternate database fixture")

            manager_log.unlink()
            fresh_home = root / "fresh home"
            fresh_config = root / "fresh config"
            fresh_unit = fresh_config / "systemd/user" / service_name
            fresh_env = {**failed_start_env, "HOME": str(fresh_home),
                         "XDG_CONFIG_HOME": str(fresh_config), "WBG_TEST_UNIT_PATH": str(fresh_unit),
                         "WBG_TEST_DISCOVERED_VAULT": str(alternate)}
            result = install(next_archive, "--install-linux-service", fresh_env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Restored the programs and service configuration", result.stderr)
            self.assertFalse((fresh_home / ".local/wobbegong-secure-private").exists())
            self.assertFalse(fresh_unit.exists())
            self.assertFalse((fresh_config / "wobbegong/headless-vault.path").exists())
            self.assertEqual(manager_log.read_text().splitlines(), start_calls + [
                f"--user stop {service_name}", "--user daemon-reload",
            ])

            manager_log.unlink()
            auto_start.unlink()
            custom_startup = Path("..") / "locally-managed.service"
            auto_start.symlink_to(custom_startup)
            result = install(next_archive, "--install-linux-service", {
                **service_env, "WBG_TEST_ACTIVE_STATE": "active",
            }, alternate)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("automatic startup could not be enabled", result.stderr)
            self.assertIn("Restored the programs and service configuration", result.stderr)
            self.assertEqual(auto_start.readlink(), custom_startup)
            self.assertEqual((service_prefix / "bin/wobbegong").read_bytes(), programs["bin/wobbegong"])
            self.assertEqual(installed_unit.read_bytes(), last_unit)
            self.assertEqual(selection.read_text(), f"{selected}\n")
            self.assertEqual(manager_log.read_text().splitlines(), start_calls + [
                f"--user stop {service_name}",
                "--user daemon-reload",
                f"--user reset-failed {service_name}",
                f"--user start {service_name}",
            ])

            manager_log.unlink()
            fresh_enable_env = {
                **fresh_env, "WBG_TEST_RESTART_EXIT": "0", "WBG_TEST_FAIL_STARTUP_RELOAD": "1",
            }
            result = install(next_archive, "--install-linux-service", fresh_enable_env, alternate)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Could not reload systemd after enabling", result.stderr)
            self.assertIn("Restored the programs and service configuration", result.stderr)
            self.assertFalse((fresh_home / ".local/wobbegong-secure-private").exists())
            self.assertFalse(fresh_unit.exists())
            self.assertFalse((fresh_config / "wobbegong/headless-vault.path").exists())
            self.assertFalse((fresh_unit.parent / "default.target.wants" / service_name).is_symlink())
            self.assertEqual(manager_log.read_text().splitlines(), start_calls + [
                "--user daemon-reload",
                f"--user stop {service_name}", "--user daemon-reload",
            ])

            manager_log.unlink()
            source_unit = unit_bytes.replace(
                b"/.local/wobbegong-secure-private/bin/wobbegong", b"/.local/bin/wobbegong",
            )
            fresh_unit.write_bytes(source_unit)
            migrated_prefix = fresh_home / ".local/wobbegong-secure-private"
            failed_migration_env = {**fresh_env, "WBG_TEST_ACTIVE_STATE": "active"}
            result = install(next_archive, "--install-linux-service", failed_migration_env, alternate)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Restored the programs and service configuration", result.stderr)
            self.assertFalse(migrated_prefix.exists())
            self.assertEqual(fresh_unit.read_bytes(), source_unit)
            self.assertEqual(manager_log.read_text().splitlines(), start_calls + [
                f"--user stop {service_name}",
                "--user daemon-reload",
                f"--user reset-failed {service_name}",
                f"--user start {service_name}",
            ])

            result = install(next_archive, "--install-linux-service", {
                **failed_migration_env, "WBG_TEST_RESTART_EXIT": "0",
            }, alternate)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(fresh_unit.read_bytes(), unit_bytes)
            self.assertEqual((migrated_prefix / "bin/wobbegong").read_bytes(), next_program)
            self.assertEqual(
                (fresh_config / "wobbegong/headless-vault.path").read_text(), f"{alternate}\n",
            )
            self.assertEqual((alternate / "vault.db").read_bytes(), b"alternate database fixture")
            self.assertIn("--service-vault ui access-code", result.stdout)

            manager_log.unlink()
            auto_start.unlink()
            auto_start.symlink_to(Path("..") / service_name)
            installed_unit.write_bytes(unit_bytes)
            unit_override_env = {**service_env, "WBG_TEST_UNIT_TYPE": "exec"}
            result = install(service_archive, "--install-linux-service", unit_override_env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("override that disables readiness reporting", result.stderr)
            self.assertEqual(manager_log.read_text().splitlines(), start_calls[:-1])

            manager_log.unlink()
            customized = unit_bytes + b"\n# local customization\n"
            installed_unit.write_bytes(customized)
            result = install(service_archive, "--install-linux-service", service_env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("existing Wobbegong user service file differs", result.stderr)
            self.assertEqual(installed_unit.read_bytes(), customized)
            self.assertFalse(manager_log.exists())

            installed_unit.unlink()
            other_unit = root / service_name
            other_unit.write_bytes(unit_bytes)
            other_service_env = {**service_env, "WBG_TEST_UNIT_PATH": str(other_unit)}
            result = install(service_archive, "--install-linux-service", other_service_env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("service from another location", result.stderr)
            self.assertFalse(installed_unit.exists())
            self.assertEqual(manager_log.read_text().splitlines(), expected_calls[:1])

            def uninstall_service(env=service_env):
                manager_log.unlink(missing_ok=True)
                return subprocess.run(
                    ["/bin/sh", LINUX_INSTALLER, "--uninstall-service"],
                    env=env, check=False, capture_output=True, text=True, timeout=10,
                )

            result = uninstall_service(other_service_env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("service from another location", result.stderr)
            self.assertEqual(manager_log.read_text().splitlines(), expected_calls[:1])

            installed_unit.write_bytes(customized)
            result = uninstall_service()
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(manager_log.exists())
            self.assertEqual(installed_unit.read_bytes(), customized)

            installed_unit.write_bytes(unit_bytes)
            extra = service_prefix / "bin/custom"
            extra.write_bytes(b"custom file")
            result = uninstall_service()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("program-only directory", result.stderr)
            self.assertEqual(manager_log.read_text().splitlines(), expected_calls[:1])
            self.assertEqual(extra.read_bytes(), b"custom file")
            extra.unlink()

            unit_queries = [
                expected_calls[0],
                f"--user show --property=DropInPaths --value {service_name}",
            ]
            result = uninstall_service({**service_env, "WBG_TEST_DROP_INS": "custom.conf"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("drop-in overrides", result.stderr)
            self.assertEqual(manager_log.read_text().splitlines(), unit_queries)
            self.assertEqual(installed_unit.read_bytes(), unit_bytes)
            self.assertTrue(service_prefix.is_dir())

            removal_calls = [*unit_queries, f"--user disable --now {service_name}", "--user daemon-reload"]
            result = uninstall_service({**service_env, "WBG_TEST_RELOAD_EXIT": "1"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("disabled service file was restored", result.stderr)
            self.assertEqual(manager_log.read_text().splitlines(), removal_calls)
            self.assertEqual(installed_unit.read_bytes(), unit_bytes)
            self.assertTrue(service_prefix.is_dir())

            result = uninstall_service()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(manager_log.read_text().splitlines(), removal_calls)
            self.assertFalse(installed_unit.exists())
            self.assertFalse(service_prefix.exists())
            self.assertEqual(selection.read_text(), f"{selected}\n")
            self.assertEqual((selected / "vault.db").read_bytes(), b"selected database fixture")
            self.assertEqual((selected / "vault.salt").read_bytes(), b"selected salt fixture")
            self.assertEqual(list(installed_unit.parent.glob(".wobbegong-service-remove.*")), [])

            again = uninstall_service()
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertEqual(manager_log.read_text().splitlines(), expected_calls[:1])

    @unittest.skipUnless(platform.system() == "Linux", "Linux package managers")
    def test_native_linux_install_only_hands_verified_bytes_to_the_package_manager(self):
        layouts = (
            (f"wobbegong-secure-private_0.1.0~test.42+git.{REVISION[:12]}-1_amd64.deb", "/usr/bin/apt-get", "install"),
            (f"wobbegong-secure-private-0.1.0.r42.g{REVISION[:12]}-1-x86_64.pkg.tar.zst", "/usr/bin/pacman", "-U"),
        )
        with tempfile.TemporaryDirectory(prefix="wbg-signed-native-") as directory:
            root = Path(directory)
            publisher = generate_key(root / "publisher")
            artifact_paths = [root / name for name, _, _ in layouts]
            approved = b"signed package fixture"
            for artifact in artifact_paths:
                artifact.write_bytes(approved)
            manifest = write_manifest(root, REVISION, artifact_paths)
            signature = manifest.with_suffix(".json.sig")
            sign_manifest(manifest, publisher)
            run = subprocess.run
            is_file = Path.is_file

            for artifact, (_, package_manager, action) in zip(artifact_paths, layouts, strict=True):
                with self.subTest(package=artifact.name):
                    launched = []

                    def install_staged_file(command, **options):
                        if command[0] != "/usr/bin/sudo":
                            return run(command, **options)
                        self.assertEqual(command[:-1], ["/usr/bin/sudo", "--", package_manager, action, "--"])
                        self.assertEqual(options, {"cwd": "/", "check": True})
                        staged = Path(command[-1])
                        self.assertEqual(staged.name, artifact.name)
                        self.assertNotEqual(staged, artifact)
                        self.assertEqual(staged.parent.stat().st_mode & 0o077, 0)
                        artifact.write_bytes(b"replacement source file")
                        self.assertEqual(staged.read_bytes(), approved)
                        launched.append(staged)
                        return subprocess.CompletedProcess(command, 0)

                    def install(revision=REVISION, signature_path=signature):
                        package_manifest.install_linux_native_package(
                            artifact, manifest, signature_path, publisher.with_suffix(".pub"), revision,
                        )

                    with (patch.object(platform, "machine", return_value="x86_64"),
                          patch.object(os, "geteuid", return_value=1000),
                          patch.object(Path, "is_file", lambda path: str(path) == package_manager or is_file(path)),
                          patch.object(subprocess, "run", side_effect=install_staged_file)):
                        with self.assertRaisesRegex(ValueError, "signature must be a regular file"):
                            install(signature_path=root / "missing.sig")
                        with self.assertRaisesRegex(ValueError, "signed source commit differs"):
                            install(REVISION[:12] + "3" * 28)
                        artifact.write_bytes(b"X" + approved[1:])
                        with self.assertRaisesRegex(ValueError, "checksum differs"):
                            install()
                        self.assertEqual(launched, [])
                        artifact.write_bytes(approved)
                        install()
                    self.assertEqual(len(launched), 1)
                    self.assertFalse(launched[0].exists())

    def test_windows_install_verifies_the_zip_before_running_powershell(self):
        native_windows = platform.system() == "Windows"
        with tempfile.TemporaryDirectory(prefix="wbg-signed-windows-") as directory:
            root = Path(directory)
            app_data = root / "test user profile"
            app_data.mkdir()
            publisher = generate_key(root / "publisher")
            archive_root = f"wobbegong-secure-private-{REVISION[:12]}-windows-x86_64"
            powershell = package_manifest.system_powershell() if native_windows else Path("powershell-fixture")
            programs = {
                f"bin/{name}": name.encode("ascii")
                for name in ("wobbegong.exe", "wbgd.exe", "wbg.exe", "libunwind.dll")
            }
            if native_windows:
                # Build a tiny runnable test payload with the Windows PowerShell compiler.
                version_fixture = root / "version-fixture.exe"
                definition = (
                    'public class VersionFixture { public static int Main(string[] args) { '
                    'return args.Length == 1 && args[0] == "--version" ? 0 : 1; } }'
                )
                subprocess.run(
                    [str(powershell), "-NoProfile", "-NonInteractive", "-Command",
                     f"Add-Type -TypeDefinition '{definition}' -OutputType ConsoleApplication "
                     "-OutputAssembly $env:WBG_VERSION_FIXTURE_PATH"],
                    env={**os.environ, "WBG_VERSION_FIXTURE_PATH": str(version_fixture)},
                    capture_output=True, check=True, timeout=15,
                )
                probe_program = version_fixture.read_bytes()
                for name in ("wobbegong.exe", "wbgd.exe", "wbg.exe"):
                    programs[f"bin/{name}"] = probe_program

            def payload_checksums(payload):
                return "".join(
                    f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in payload.items()
                ).encode("ascii")

            checksums = payload_checksums(programs)
            files = {**programs, "install.ps1": WINDOWS_INSTALLER.read_bytes(), "SHA256SUMS": checksums}

            def make_package(name, members):
                output = root / name
                output.mkdir()
                artifact = output / f"{archive_root}.zip"
                with zipfile.ZipFile(artifact, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                    for member, data in members.items():
                        archive.writestr(f"{archive_root}/{member}", data)
                return artifact, write_manifest(output, REVISION, [artifact])

            artifact, manifest = make_package("good", files)
            incomplete, incomplete_manifest = make_package("incomplete", programs)
            unexpected, unexpected_manifest = make_package("unexpected", {**files, "bin/extra.exe": b"extra"})
            for other_manifest in (incomplete_manifest, unexpected_manifest):
                sign_manifest(other_manifest, publisher)

            launched = []
            run = subprocess.run

            def inspect_installer(command, **options):
                if command[0] != str(powershell):
                    return run(command, **options)
                stage = options["cwd"]
                self.assertEqual(stage.parent, app_data)
                self.assertEqual(command[-3:], ["RemoteSigned", "-File", str(stage / "install.ps1")])
                for name, contents in files.items():
                    self.assertEqual((stage / name).read_bytes(), contents)
                launched.append(stage)
                if native_windows:
                    return run(command, **options)
                return subprocess.CompletedProcess(command, 0)

            def install(zip_path, manifest_path):
                package_manifest.install_windows_package(
                    zip_path, manifest_path, manifest_path.with_suffix(".json.sig"),
                    publisher.with_suffix(".pub"), REVISION,
                )

            with (patch.dict(os.environ, {"LOCALAPPDATA": str(app_data)}),
                  patch.object(platform, "system", return_value="Windows"),
                  patch.object(platform, "machine", return_value="AMD64"),
                  patch.object(package_manifest, "system_powershell", return_value=powershell),
                  patch.object(subprocess, "run", side_effect=inspect_installer)):
                with self.assertRaisesRegex(ValueError, "signature must be a regular file"):
                    install(artifact, manifest)
                sign_manifest(manifest, publisher)
                revocations = root / package_manifest.REVOCATIONS_NAME
                revoke_publisher(revocations, publisher)
                with self.assertRaisesRegex(ValueError, "local revocation list"):
                    install(artifact, manifest)
                revocations.unlink()
                approved = artifact.read_bytes()
                artifact.write_bytes(b"X" + approved[1:])
                with self.assertRaisesRegex(ValueError, "checksum differs"):
                    install(artifact, manifest)
                artifact.write_bytes(approved)
                with self.assertRaisesRegex(ValueError, "missing installer files"):
                    install(incomplete, incomplete_manifest)
                with self.assertRaisesRegex(ValueError, "unexpected archive member"):
                    install(unexpected, unexpected_manifest)
                self.assertEqual(launched, [])
                install(artifact, manifest)

            self.assertEqual(len(launched), 1)
            self.assertFalse(launched[0].exists())
            if native_windows:
                installed = app_data / "WobbegongSecurePrivate"
                build_id = hashlib.sha256(checksums).hexdigest()
                self.assertEqual((installed / "current-build.txt").read_text(), build_id)
                for name, contents in programs.items():
                    self.assertEqual((installed / "builds" / build_id / Path(name).name).read_bytes(), contents)

                broken_programs = {**programs, "bin/wbg.exe": b"not a Windows executable"}
                broken_files = {**files, **broken_programs, "SHA256SUMS": payload_checksums(broken_programs)}
                broken, broken_manifest = make_package("unstartable", broken_files)
                sign_manifest(broken_manifest, publisher)
                with patch.dict(os.environ, {"LOCALAPPDATA": str(app_data)}):
                    with self.assertRaises(subprocess.CalledProcessError):
                        install(broken, broken_manifest)
                self.assertEqual((installed / "current-build.txt").read_text(), build_id)
                self.assertEqual({entry.name for entry in (installed / "builds").iterdir()}, {build_id})


    def test_sbom_licenses_and_third_party_notices_bundling(self):
        self.assertEqual(normalize_spdx_expression("MIT/Apache-2.0"), "MIT OR Apache-2.0")
        self.assertEqual(normalize_spdx_expression("Apache-2.0 / MIT"), "Apache-2.0 OR MIT")
        with tempfile.TemporaryDirectory(prefix="wbg-notices-") as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n', encoding="utf-8")
            (root / "Cargo.lock").write_text(
                'version = 4\n'
                '[[package]]\nname = "mit-a"\nversion = "1.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{"1" * 64}"\n'
                '[[package]]\nname = "pam-client2"\nversion = "0.5.5"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{"2" * 64}"\n',
                encoding="utf-8",
            )
            ws_dir = root / "crates" / "wbg-app"
            ws_dir.mkdir(parents=True)
            ws_manifest = ws_dir / "Cargo.toml"
            ws_manifest.write_text('[package]\nname = "wbg-app"\nversion.workspace = true\n', encoding="utf-8")

            mit_dir = root / "registry" / "mit-a-1.0.0"
            mit_dir.mkdir(parents=True)
            mit_manifest = mit_dir / "Cargo.toml"
            mit_manifest.write_text(
                '[package]\nname = "mit-a"\nversion = "1.0.0"\nlicense = "MIT/Apache-2.0"\n'
                'repository = "https://example.invalid/mit-a"\n',
                encoding="utf-8",
            )
            (mit_dir / "LICENSE-MIT").write_text("Copyright 2026 Example Author\nMIT text\n", encoding="utf-8")
            (mit_dir / "NOTICE").write_text("Notice for mit-a\n", encoding="utf-8")

            pam_dir = root / "registry" / "pam-client2-0.5.5"
            pam_dir.mkdir(parents=True)
            pam_manifest = pam_dir / "Cargo.toml"
            pam_manifest.write_text(
                '[package]\nname = "pam-client2"\nversion = "0.5.5"\nlicense = "MPL-2.0"\n'
                'repository = "https://example.invalid/pam-client2"\n',
                encoding="utf-8",
            )
            (pam_dir / "LICENSE").write_text("Mozilla Public License Version 2.0\n", encoding="utf-8")

            vodo_dir = root / "third_party" / "vodozemac-0.10.0"
            vodo_dir.mkdir(parents=True)
            vodo_manifest = vodo_dir / "Cargo.toml"
            vodo_manifest.write_text(
                '[package]\nname = "vodozemac"\nversion = "0.10.0"\nlicense = "Apache-2.0"\n',
                encoding="utf-8",
            )
            (vodo_dir / "LICENSE").write_text("Apache License Version 2.0\n", encoding="utf-8")

            builds = {
                "x86_64-unknown-linux-gnu": {
                    f"path+file://{ws_dir}#wbg-app@0.1.0": ws_manifest,
                    "registry+https://github.com/rust-lang/crates.io-index#mit-a@1.0.0": mit_manifest,
                    "registry+https://github.com/rust-lang/crates.io-index#pam-client2@0.5.5": pam_manifest,
                    f"path+file://{vodo_dir}#vodozemac@0.10.0": vodo_manifest,
                }
            }
            artifact = root / "sample.tar.gz"
            artifact.write_bytes(b"fixture")
            sbom = write_sbom(
                artifact, artifact.name, REVISION, builds, root=root, ui_assets={},
                payload={"bin/app": b"elf"},
                native_imports={"bin/app": ("x86_64-unknown-linux-gnu", ["libc.so.6", "libpam.so.0"])},
            )
            components = {c["name"]: c for c in json.loads(sbom.read_text(encoding="utf-8"))["components"]}
            self.assertEqual(components["mit-a"]["licenses"], [{"expression": "MIT OR Apache-2.0"}])
            self.assertEqual(components["pam-client2"]["licenses"], [{"expression": "MPL-2.0"}])
            self.assertEqual(components["vodozemac"]["licenses"], [{"expression": "Apache-2.0"}])
            self.assertNotIn("licenses", components["wbg-app"])

            notices = render_third_party_notices(
                builds, root=root, artifact_name=artifact.name, revision=REVISION,
                native_imports={"bin/app": ("x86_64-unknown-linux-gnu", ["libc.so.6", "libpam.so.0"])},
                payload={"bin/app": b"elf"},
            ).decode("utf-8")
            self.assertNotIn(str(root), notices)
            self.assertNotIn("Crate: wbg-app", notices)
            self.assertIn("Crate: mit-a 1.0.0", notices)
            self.assertIn("Copyright 2026 Example Author", notices)
            self.assertIn("Notice for mit-a", notices)
            self.assertIn("MPL-2.0 Source Availability Notice", notices)
            self.assertIn("pam-client2 0.5.5 (MPL-2.0): https://crates.io/crates/pam-client2/0.5.5", notices)
            self.assertIn("Apache-2.0 Section 4(b) Modification Notice (vodozemac 0.10.0)", notices)
            self.assertIn("third_party/VODOZEMAC_PATCH.md", notices)
            self.assertIn("libc.so.6, libpam.so.0", notices)

    def test_rc_zip_notices_require_pinned_versions_revisions_and_texts(self):
        with tempfile.TemporaryDirectory(prefix="wbg-rc-zip-") as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n')
            licenses = root / "licensing/rc-zip"
            licenses.mkdir(parents=True)
            names = ("LICENSE-APACHE", "LICENSE-MIT")
            for name in names:
                shutil.copyfile(SCRIPT.parents[1] / "licensing/rc-zip" / name, licenses / name)

            packages = {}
            pinned = (
                ("rc-zip", "5.4.1", "373fa9bbbdef30d006e2b025e5be8c8ea1bc49dd"),
                ("rc-zip-sync", "4.4.2", "f46af6f1dec292ec9570fc74079ce0a9b99359f6"),
            )
            for name, version, revision in (*pinned, ("rc-zip", "5.4.2", pinned[0][2])):
                crate = root / "registry" / f"{name}-{version}"
                crate.mkdir(parents=True)
                manifest = crate / "Cargo.toml"
                manifest.write_text(
                    f'[package]\nname = "{name}"\nversion = "{version}"\n'
                    'license = "Apache-2.0 OR MIT"\nrepository = "https://github.com/bearcove/rc-zip"\n'
                )
                (crate / ".cargo_vcs_info.json").write_text(json.dumps({
                    "git": {"sha1": revision}, "path_in_vcs": name,
                }))
                packages[CRATES_IO + f"{name}@{version}"] = manifest

            def render():
                return render_third_party_notices(
                    {"x86_64-unknown-linux-gnu": packages}, root=root,
                    artifact_name="fixture.tar.gz", revision=REVISION,
                ).decode("utf-8")

            notices = render()
            for name, version, revision in pinned:
                entry = notices.split(f"Crate: {name} {version}\n", 1)[1].split("\n\n", 1)[0]
                self.assertEqual(entry.count(" -> [TEXT-"), 2)
                for filename in names:
                    self.assertIn(f"{revision}/{filename} -> [TEXT-", entry)
            newer = notices.split("Crate: rc-zip 5.4.2\n", 1)[1].split("\n\n", 1)[0]
            self.assertIn("none bundled", newer)
            self.assertIn("(2 unique texts)", notices)
            for filename in names:
                self.assertEqual(notices.count((licenses / filename).read_text(encoding="utf-8").rstrip()), 1)

            for name, version, revision in pinned:
                metadata = packages[CRATES_IO + f"{name}@{version}"].with_name(".cargo_vcs_info.json")
                original = metadata.read_text()
                metadata.write_text(original.replace(revision, "0" * 40))
                with self.subTest(crate=name), self.assertRaises(ValueError):
                    render()
                metadata.write_text(original)
            (licenses / "LICENSE-MIT").write_text("Altered license\n")
            with self.assertRaises(ValueError):
                render()


if __name__ == "__main__":
    unittest.main()
