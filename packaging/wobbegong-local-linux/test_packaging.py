"""Adversarial tests for private Wobbegong Local installer fixtures."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock


_DIRECTORY = Path(__file__).resolve(strict=True).parent
_SPEC = importlib.util.spec_from_file_location("wobbegong_local_linux_build", _DIRECTORY / "build.py")
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("could not load installer builder")
build = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = build
_SPEC.loader.exec_module(build)

_VERIFY_SPEC = importlib.util.spec_from_file_location(
    "wobbegong_local_linux_verify",
    _DIRECTORY / "verify_installed.py",
)
if _VERIFY_SPEC is None or _VERIFY_SPEC.loader is None:
    raise RuntimeError("could not load installed verifier")
verify_installed = importlib.util.module_from_spec(_VERIFY_SPEC)
sys.modules[_VERIFY_SPEC.name] = verify_installed
_VERIFY_SPEC.loader.exec_module(verify_installed)


class PackagingTests(unittest.TestCase):
    maxDiff = None

    def _fresh_output(self, parent: Path, name: str = "output") -> Path:
        output = parent / name
        return build._validate_output(output)

    def test_source_allowlist_is_the_plaintext_client_only(self) -> None:
        self.assertEqual(len(build.PYTHON_MODULES), 9)
        self.assertEqual(len(build.WEB_ASSETS), 5)
        self.assertEqual(set(build.PYTHON_MODULES), {path.name for path in (build.CLIENT_SOURCE_DIR / "wobbegong_local").glob("*.py")})
        self.assertEqual(set(build.WEB_ASSETS), {path.name for path in (build.CLIENT_SOURCE_DIR / "web").iterdir() if path.is_file()})
        files = build._payload_files(portable=False)
        paths = set(files)
        self.assertNotIn("usr/lib/wobbegong-local-prototype/wobbegong-local.cmd", paths)
        self.assertFalse(any("test" in Path(path).parts for path in paths))
        self.assertFalse(any("compute" in path or "secure-" in path or "carrier" in path for path in paths))
        self.assertFalse(any(path.endswith((".pyc", ".zip")) or "__pycache__" in path for path in paths))

    def test_payload_is_exact_regular_bounded_and_fixed_mode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-package-test-") as temporary:
            root = Path(temporary) / "root"
            expected = build._build_payload(root, portable=False)
            build.verify_payload(root, portable=False)
            actual = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}
            self.assertEqual(actual, set(expected))
            for relative, item in expected.items():
                metadata = os.lstat(root / relative)
                self.assertTrue(stat.S_ISREG(metadata.st_mode))
                self.assertFalse(stat.S_ISLNK(metadata.st_mode))
                self.assertEqual(metadata.st_nlink, 1)
                self.assertEqual(stat.S_IMODE(metadata.st_mode), item.mode)
                self.assertFalse(stat.S_IMODE(metadata.st_mode) & 0o6022)
            directories = [root, *(path for path in root.rglob("*") if path.is_dir())]
            self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o755 for path in directories))

    def test_payload_verifier_rejects_an_unexpected_directory_symlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-package-link-test-") as temporary:
            root = Path(temporary) / "root"
            build._build_payload(root, portable=False)
            link = root / "usr" / "lib" / build.PACKAGE_NAME / "linked-web"
            link.symlink_to("web", target_is_directory=True)
            with self.assertRaises(build.PackagingError):
                build.verify_payload(root, portable=False)

    def test_manifest_keeps_every_promotion_boundary_closed(self) -> None:
        files = build._payload_files(portable=False)
        path = "usr/share/doc/wobbegong-local-prototype/PAYLOAD-MANIFEST.v1.json"
        manifest = json.loads(files[path].data)
        for field in (
            "automatic_update_activation",
            "distribution_authorized",
            "end_to_end_encryption",
            "public_release",
            "remote_delivery",
            "service_installed",
            "shared_compute",
        ):
            self.assertIs(manifest[field], False)
        self.assertEqual(manifest["license_policy"], "unresolved")
        recorded = {item["path"] for item in manifest["files"]}
        self.assertEqual(recorded, set(files) - {path})

    def test_wrappers_use_absolute_isolated_python_and_no_update_flags(self) -> None:
        system = build._payload_files(portable=False)
        portable = build._payload_files(portable=True)
        for mapping, prefix in ((system, "usr/"), (portable, "")):
            for name in ("wobbegong-local", "wobbegong-headless"):
                wrapper = mapping[f"{prefix}bin/{name}"].data.decode("ascii")
                self.assertIn("exec /usr/bin/python3 -I -B", wrapper)
                self.assertNotIn("/usr/bin/env", wrapper)
                self.assertNotIn("update", wrapper.lower())
                self.assertNotIn("sudo", wrapper.lower())

    def test_templates_have_dependencies_but_no_install_hooks(self) -> None:
        debian = (_DIRECTORY / "debian" / "control.in").read_text(encoding="utf-8")
        rpm = (_DIRECTORY / "rpm" / "wobbegong-local-prototype.spec.in").read_text(encoding="utf-8")
        arch = (_DIRECTORY / "arch" / "PKGBUILD.in").read_text(encoding="utf-8")
        self.assertIn("python3 (>= 3.10)", debian)
        self.assertIn("Requires:       python3 >= 3.10", rpm)
        self.assertIn("depends=('python>=3.10')", arch)
        self.assertNotRegex(rpm, r"(?m)^%(?:pre|post|preun|postun|trigger)(?:\s|$)")
        self.assertNotIn("install=", arch)
        combined = "\n".join((debian, rpm, arch)).lower()
        for forbidden in ("systemd", "desktop", "autostart", "dbus", "curl", "wget", "sudo"):
            self.assertNotIn(forbidden, combined)
        self.assertIn("License:        NOASSERTION", rpm)
        self.assertIn("license=('NOASSERTION')", arch)
        self.assertIn("/usr/bin/mkdir", rpm)
        self.assertIn("/usr/bin/cp", rpm)
        self.assertIn("/usr/bin/cp", arch)

    def test_source_reader_rejects_links_hardlinks_specials_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-source-test-") as temporary:
            root = Path(temporary)
            regular = root / "regular"
            regular.write_text("bounded", encoding="utf-8")
            symlink = root / "symlink"
            symlink.symlink_to(regular)
            hardlink = root / "hardlink"
            os.link(regular, hardlink)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            with mock.patch.object(build, "WORKSPACE_ROOT", root):
                for path in ("regular", "hardlink", "symlink", "fifo", "../escape"):
                    with self.subTest(path=path), self.assertRaises(build.PackagingError):
                        build._read_source(path)

    def test_output_rejects_existing_relative_outside_and_symlink_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-output-test-") as temporary:
            parent = Path(temporary).resolve(strict=True)
            clean_workspace = parent / "clean-workspace"
            clean_workspace.mkdir()
            with mock.patch.object(build, "WORKSPACE_ROOT", clean_workspace):
                clean_output = build._validate_output(parent / "clean-output")
            self.assertTrue(clean_output.is_dir())
            existing = parent / "existing"
            existing.mkdir()
            link = parent / "link"
            link.symlink_to(existing, target_is_directory=True)
            for candidate in (existing, link / "child", Path("relative"), Path("/var/tmp/wobbegong-outside")):
                with self.subTest(candidate=candidate), self.assertRaises(build.PackagingError):
                    build._validate_output(candidate)

    def test_native_environment_drops_user_builder_configuration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-native-environment-") as temporary:
            with mock.patch.dict(
                os.environ,
                {
                    "MAKEPKG_CONF": "/tmp/hostile-makepkg.conf",
                    "RPM_CONFIGDIR": "/tmp/hostile-rpm-config",
                    "RPM_MACROS": "/tmp/hostile-rpm-macros",
                },
                clear=False,
            ):
                environment = build._native_environment(Path(temporary))
            self.assertEqual(environment["PATH"], "/usr/bin:/bin")
            self.assertEqual(environment["LC_ALL"], "C")
            self.assertTrue(environment["HOME"].startswith(temporary))
            for name in ("MAKEPKG_CONF", "RPM_CONFIGDIR", "RPM_MACROS"):
                self.assertNotIn(name, environment)
            builder_source = (_DIRECTORY / "build.py").read_text(encoding="utf-8")
            self.assertIn("%{BUILDHOST}", builder_source)
            self.assertNotIn("%{BUILTHOST}", builder_source)
            self.assertIn('{"python3 >= 3.10", "/bin/sh", "/usr/bin/env"}', builder_source)

    def test_portable_parent_checks_require_trusted_ancestor_owners(self) -> None:
        for name in ("install.sh.in", "uninstall.sh.in"):
            source = (_DIRECTORY / "portable" / name).read_text(encoding="utf-8")
            self.assertIn('trusted_owners = {0, os.geteuid(), os.lstat("/").st_uid}', source)
            self.assertIn("parent_value.st_uid in trusted_owners", source)
            self.assertIn("parent_mode & stat.S_ISVTX", source)

    def test_native_artifact_boundary_rejects_links_and_oversize_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-native-artifact-") as temporary:
            root = Path(temporary)
            regular = root / "regular"
            regular.write_bytes(b"artifact")
            regular.chmod(0o644)
            build._validate_artifact(regular)
            link = root / "link"
            link.symlink_to(regular)
            with self.assertRaises(build.PackagingError):
                build._validate_artifact(link)
            oversized = root / "oversized"
            with oversized.open("wb") as stream:
                stream.truncate(build.MAX_ARTIFACT_BYTES + 1)
            oversized.chmod(0o644)
            with self.assertRaises(build.PackagingError):
                build._validate_artifact(oversized)

    def test_prepare_emits_all_native_inputs_without_installing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-prepare-parent-") as temporary:
            output = self._fresh_output(Path(temporary))
            build.prepare(output)
            expected = {
                "BUILD_COMMANDS.txt",
                "arch-build/PKGBUILD",
                f"arch-build/{build.PACKAGE_NAME}-{build.VERSION}.tar.gz",
                "debian-root/DEBIAN/control",
                f"rpm-build/SOURCES/{build.PACKAGE_NAME}-{build.VERSION}.tar.gz",
                f"rpm-build/SPECS/{build.PACKAGE_NAME}.spec",
                f"{build.PACKAGE_NAME}-{build.FULL_VERSION}-portable.tar.gz",
                f"{build.PACKAGE_NAME}-{build.VERSION}.tar.gz",
            }
            files = {path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()}
            self.assertTrue(expected <= files)
            commands = (output / "BUILD_COMMANDS.txt").read_text(encoding="utf-8")
            self.assertNotIn("sudo", commands)
            self.assertNotIn("install ./", commands)
            self.assertIn("no command installs a package", commands)

    def test_portable_bundle_check_install_refusal_and_exact_uninstall(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-portable-test-") as temporary:
            root = Path(temporary)
            output = self._fresh_output(root, "build")
            archive = build._create_portable_archive(output)
            with tarfile.open(archive, "r:gz") as source:
                source.extractall(root, filter="data")
            bundle = root / f"{build.PACKAGE_NAME}-{build.FULL_VERSION}"
            check = subprocess.run(
                [bundle / "install.sh", "--check"],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertEqual(check.returncode, 0, check.stderr.decode("utf-8", "replace"))

            unexpected_directory = bundle / "unexpected-empty-directory"
            unexpected_directory.mkdir()
            rejected_extra = subprocess.run(
                [bundle / "install.sh", "--check"],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(rejected_extra.returncode, 0)
            unexpected_directory.rmdir()

            checked_file = bundle / "payload" / "lib" / build.PACKAGE_NAME / "web" / "index.html"
            checked_bytes = checked_file.read_bytes()
            checked_file.write_bytes(checked_bytes + b"tampered")
            rejected_digest = subprocess.run(
                [bundle / "install.sh", "--check"],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(rejected_digest.returncode, 0)
            checked_file.write_bytes(checked_bytes)

            parent = root / "prefix parent's parent"
            parent.mkdir(mode=0o700)
            prefix = parent / "install"

            prefix.mkdir()
            rejected_existing = subprocess.run(
                [bundle / "install.sh", "--prefix", prefix],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(rejected_existing.returncode, 0)
            self.assertEqual(list(prefix.iterdir()), [])
            prefix.rmdir()

            alias_target = parent / "alias-target"
            alias_target.mkdir()
            prefix.symlink_to(alias_target, target_is_directory=True)
            rejected_alias = subprocess.run(
                [bundle / "install.sh", "--prefix", prefix],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(rejected_alias.returncode, 0)
            self.assertEqual(list(alias_target.iterdir()), [])
            prefix.unlink()

            insecure_parent = root / "insecure-parent"
            insecure_parent.mkdir(mode=0o777)
            insecure_parent.chmod(0o777)
            rejected_parent = subprocess.run(
                [bundle / "install.sh", "--prefix", insecure_parent / "install"],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(rejected_parent.returncode, 0)
            self.assertFalse((insecure_parent / "install").exists())

            insecure_ancestor = root / "insecure-ancestor"
            insecure_ancestor.mkdir(mode=0o777)
            insecure_ancestor.chmod(0o777)
            private_child = insecure_ancestor / "private-child"
            private_child.mkdir(mode=0o700)
            rejected_ancestor = subprocess.run(
                [bundle / "install.sh", "--prefix", private_child / "install"],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(rejected_ancestor.returncode, 0)
            self.assertFalse((private_child / "install").exists())

            install = subprocess.run(
                [bundle / "install.sh", "--prefix", prefix],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertEqual(install.returncode, 0, install.stderr.decode("utf-8", "replace"))
            install_lines = install.stdout.decode("utf-8").splitlines()
            run_line = next(line for line in install_lines if line.startswith("Run: "))
            verify_line = next(line for line in install_lines if line.startswith("Verify: "))
            self.assertEqual(
                shlex.split(run_line.removeprefix("Run: ")),
                [os.fspath(prefix / "bin" / "wobbegong-local"), "--port", "0"],
            )
            self.assertEqual(
                shlex.split(verify_line.removeprefix("Verify: ")),
                [
                    "/usr/bin/python3",
                    "-I",
                    "-B",
                    os.fspath(bundle / "verify_installed.py"),
                    "--prefix",
                    os.fspath(prefix),
                ],
            )
            verify_installed._verify_modes(prefix)
            installed_file = prefix / "lib" / build.PACKAGE_NAME / "web" / "index.html"
            installed_bytes = installed_file.read_bytes()
            installed_file.write_bytes(installed_bytes + b"tampered")
            with self.assertRaises(verify_installed.VerificationError):
                verify_installed._verify_modes(prefix)
            installed_file.write_bytes(installed_bytes)
            state = root / "state-outside-prefix.json"
            state.write_bytes(b'{"private":"plaintext-state-must-survive"}\n')
            state_digest = hashlib.sha256(state.read_bytes()).hexdigest()

            extra = prefix / "unexpected"
            extra.write_text("do not delete", encoding="utf-8")
            refused = subprocess.run(
                [bundle / "uninstall.sh", "--prefix", prefix],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertTrue(prefix.is_dir())
            self.assertTrue(extra.is_file())
            extra.unlink()
            removed = subprocess.run(
                [bundle / "uninstall.sh", "--prefix", prefix],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertEqual(removed.returncode, 0, removed.stderr.decode("utf-8", "replace"))
            self.assertFalse(prefix.exists())
            self.assertEqual(hashlib.sha256(state.read_bytes()).hexdigest(), state_digest)

    def test_uninstall_resumes_after_every_bounded_deletion_cut(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-uninstall-cut-test-") as temporary:
            root = Path(temporary)
            output = self._fresh_output(root, "build")
            archive = build._create_portable_archive(output)
            with tarfile.open(archive, "r:gz") as source:
                source.extractall(root, filter="data")
            bundle = root / f"{build.PACKAGE_NAME}-{build.FULL_VERSION}"
            payload_files = sorted(build._payload_files(portable=True))
            removable_files = [
                path for path in payload_files if path != ".wobbegong-local-prototype-root"
            ]
            directories: set[Path] = set()
            for relative in payload_files:
                parent = Path(relative).parent
                while parent != Path("."):
                    directories.add(parent)
                    parent = parent.parent
            removable_directories = sorted(directories, key=lambda item: (-len(item.parts), item.as_posix()))
            operations = [
                *(('file', Path(path)) for path in removable_files),
                *(('directory', path) for path in removable_directories),
                ('marker', Path('.wobbegong-local-prototype-root')),
                ('tree', Path('.')),
                ('token', Path('.')),
                ('quarantine', Path('.')),
            ]
            parent = root / "cut-prefixes"
            parent.mkdir(mode=0o700)
            token = (
                "org.wobbegong.private-local-prototype-removal/v1\n"
                f"package={build.PACKAGE_NAME}\nversion={build.FULL_VERSION}\n"
            )
            for cut in range(len(operations) + 1):
                with self.subTest(cut=cut):
                    prefix = parent / f"cut-{cut}"
                    shutil.copytree(bundle / "payload", prefix)
                    quarantine = parent / f".cut-{cut}.wobbegong-remove"
                    quarantine.mkdir(mode=0o700)
                    token_path = quarantine / ".wobbegong-local-prototype-removal"
                    token_path.write_text(token, encoding="ascii")
                    token_path.chmod(0o600)
                    tree = quarantine / "tree"
                    prefix.rename(tree)
                    for kind, relative in operations[:cut]:
                        target = tree if kind == "tree" else tree / relative
                        if kind in ("file", "marker"):
                            target.unlink(missing_ok=True)
                        elif kind == "token":
                            token_path.unlink(missing_ok=True)
                        elif kind == "quarantine":
                            quarantine.rmdir()
                        else:
                            target.rmdir()
                    removed = subprocess.run(
                        [bundle / "uninstall.sh", "--prefix", prefix],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(removed.returncode, 0, removed.stderr.decode("utf-8", "replace"))
                    self.assertFalse(prefix.exists())
                    self.assertFalse(quarantine.exists())

    def test_installed_verifier_scopes_system_layout_to_owned_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-system-prefix-") as temporary:
            root = Path(temporary) / "root"
            build._build_payload(root, portable=False)
            prefix = root / "usr"
            unrelated = prefix / "bin" / "unrelated-system-link"
            unrelated.symlink_to("/nonexistent")
            with mock.patch.object(verify_installed, "_verify_owner"):
                verify_installed._verify_modes(prefix)
                extra = prefix / "lib" / build.PACKAGE_NAME / "unexpected"
                extra.write_text("unexpected", encoding="utf-8")
                with self.assertRaises(verify_installed.VerificationError):
                    verify_installed._verify_modes(prefix)

    def test_portable_archive_has_safe_members_and_root_metadata(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-archive-test-") as temporary:
            output = self._fresh_output(Path(temporary))
            archive = build._create_portable_archive(output)
            with tarfile.open(archive, "r:gz") as source:
                members = source.getmembers()
            self.assertGreater(len(members), 1)
            for member in members:
                self.assertFalse(member.issym() or member.islnk() or member.isdev())
                self.assertTrue(member.isdir() or member.isfile())
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)
                self.assertFalse(member.mode & 0o6022)
                path = Path(member.name)
                self.assertFalse(path.is_absolute())
                self.assertNotIn("..", path.parts)


if __name__ == "__main__":
    unittest.main()
