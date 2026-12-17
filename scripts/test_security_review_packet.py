"""Local source packet tests and the Alpha checkout inventory check."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

try:
    import tomllib
except ModuleNotFoundError:  # Keep the existing packet suite importable on 3.10.
    tomllib = None

from scripts import security_review_packet as packet


SOURCE_LIST = "docs/security-review/source-files.v1.json"
SOURCE_SCHEMA = "wobbegong-security-review-source-list-v1"
PACKET_SCHEMA = "wobbegong-security-review-packet-v1"
REQUIRED = (
    "Cargo.toml", "Cargo.lock", "docs/SECURITY_REVIEW_PACKET.md",
    SOURCE_LIST, "scripts/security_review_packet.py",
)
EXAMPLE = "crates/example/src/lib.rs"
HPKE_SOURCES = (
    "testing/crypto_interop/path_hpke_openssl.c",
    "testing/crypto_interop/path_hpke.v1.txt",
)
OLM_SOURCE = "testing/crypto_interop/olm_reference.py"
PIDFD_ANCILLARY_SOURCES = frozenset({
    "testing/pidfd_ancillary/Cargo.lock",
    "testing/pidfd_ancillary/Cargo.toml",
    "testing/pidfd_ancillary/README.md",
    "testing/pidfd_ancillary/src/main.rs",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/Cargo.lock",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/Cargo.toml",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/PROVENANCE.json",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/README.md",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/src/lib.rs",
    "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/src/sys.rs",
})
PIDFD_ANCILLARY_SCRIPTS = frozenset({
    "scripts/test_linux_pidfd_ancillary.py",
    "scripts/validate_linux_pidfd_ancillary.py",
})
WAYLAND_SOURCES = (
    "testing/wayland_connection/Cargo.lock",
    "testing/wayland_connection/Cargo.toml",
    "testing/wayland_connection/README.md",
    "testing/wayland_connection/src/main.rs",
)
GTK_DISPLAY_SOURCES = (
    "testing/gtk_display_connection/README.md",
    "testing/gtk_display_connection/probe.c",
)
GTK_INHERITED_SOURCES = (
    "testing/gtk_inherited_display/README.md",
    "testing/gtk_inherited_display/probe.c",
)
GTK_OWNED_SOURCES = (
    "testing/gtk_owned_display/README.md",
    "testing/gtk_owned_display/gtk-4.22.4-owned-fd.patch",
    "testing/gtk_owned_display/probe.c",
)
GTK_RUST_CANDIDATE_SOURCES = frozenset({
    'scripts/run_gtk_rust_candidate_tests.py',
    'scripts/test_gtk_rust_candidate_harness.py',
    'clients/linux-desktop-spike-fixture/fixture.v3.json',
    'clients/linux-gtk4-rust-candidate/Cargo.toml',
    'clients/linux-gtk4-rust-candidate/README.md',
    'clients/linux-gtk4-rust-candidate/src/application.rs',
    'clients/linux-gtk4-rust-candidate/src/application_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/diagnostics_file.rs',
    'clients/linux-gtk4-rust-candidate/src/diagnostics_file_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/diagnostics_publication_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/diagnostics_ui.rs',
    'clients/linux-gtk4-rust-candidate/src/file_picker_owner.rs',
    'clients/linux-gtk4-rust-candidate/src/file_picker_ui.rs',
    'clients/linux-gtk4-rust-candidate/src/main.rs',
    'clients/linux-gtk4-rust-candidate/src/model.rs',
    'clients/linux-gtk4-rust-candidate/src/native_external.rs',
    'clients/linux-gtk4-rust-candidate/src/persistence.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_attempt.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_capture.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_frame.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_owner.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_pipewire.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_protocol.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_protocol_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_remote_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_transport.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_ui.rs',
    'clients/linux-gtk4-rust-candidate/src/portal_window.rs',
    'clients/linux-gtk4-rust-candidate/src/ui.rs',
    'clients/linux-gtk4-rust-candidate/src/ui_diagnostics_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/ui_native_external_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/ui_notification_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/ui_persistence_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/ui_startup_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/ui_tests.rs',
    'clients/linux-gtk4-rust-candidate/src/ui_trace_tests.rs',
})
NATIVE_PROFILE_LAUNCHER_SOURCES = (
    "crates/secure-endpoint/src/bin/native-profile-launcher.rs",
    "crates/secure-endpoint/src/bin/native-profile-launcher/authentication.rs",
    "crates/secure-endpoint/src/bin/native-profile-launcher/authentication_tests.rs",
    "crates/secure-endpoint/src/bin/native-profile-launcher/config.rs",
    "crates/secure-endpoint/src/bin/native-profile-launcher/config_tests.rs",
    "crates/secure-endpoint/src/bin/native-profile-launcher/contact.rs",
    "crates/secure-endpoint/src/bin/native-profile-launcher/contact_tests.rs",
    "crates/secure-endpoint/src/bin/native-profile-launcher/prepare.rs",
    "crates/secure-endpoint/src/bin/native-profile-launcher/prepare_tests.rs",
    "crates/secure-endpoint/src/integration_evidence/native_logind/startup.rs",
    "crates/secure-endpoint/src/integration_evidence/native_logind/startup_fixture_tests.rs",
    "crates/secure-endpoint/src/integration_evidence/native_logind/startup_tests.rs",
    "docs/NATIVE_PROFILE_LAUNCHER.md",
)
FILE_LIMIT = 4 * 1024 * 1024
TOTAL_LIMIT = 32 * 1024 * 1024
DESKTOP_INPUTS = frozenset({
    "crates/secure-endpoint/src/integration_evidence/native_logind.rs",
    "crates/secure-endpoint/src/integration_evidence/native_logind/desktop_tests.rs",
    "scripts/run_native_custody_tests.py",
    "scripts/run_native_desktop_tests.py",
    "scripts/test_native_desktop_harness.py",
})
MAX_INVENTORY_ENTRIES = 4096


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


CANDIDATE_MODEL_SOURCES = frozenset({
    'clients/linux-candidate-model/Cargo.toml',
    'clients/linux-candidate-model/README.md',
    'clients/linux-candidate-model/src/capture_frame.rs',
    'clients/linux-candidate-model/src/capture_owner.rs',
    'clients/linux-candidate-model/src/diagnostics_file.rs',
    'clients/linux-candidate-model/src/diagnostics_file_tests.rs',
    'clients/linux-candidate-model/src/file_picker_owner.rs',
    'clients/linux-candidate-model/src/lib.rs',
    'clients/linux-candidate-model/src/model.rs',
    'clients/linux-candidate-model/src/model_attachment_tests.rs',
    'clients/linux-candidate-model/src/model_diagnostics_tests.rs',
    'clients/linux-candidate-model/src/model_external_tests.rs',
    'clients/linux-candidate-model/src/model_native_tests.rs',
    'clients/linux-candidate-model/src/model_tests.rs',
    'clients/linux-candidate-model/src/model_trace_tests.rs',
    'clients/linux-candidate-model/src/persistence.rs',
    'clients/linux-candidate-model/src/persistence_tests.rs',
    'clients/linux-candidate-model/tests/public_adapter.rs',
})

INVITATION_ROUTE_SOURCES = frozenset({
    'crates/secure-client-session/src/core_contact_invitation.rs',
    'crates/secure-client-session/src/core_contact_invitation_tests.rs',
    'crates/secure-endpoint/src/integration_evidence/native_client_invitation.rs',
    'crates/secure-endpoint/src/integration_evidence/native_profile_invitation.rs',
    'crates/secure-endpoint/src/integration_evidence/native_profile_invitation_tests.rs',
})

def checkout_build_inputs(root):
    """Governance-only names, never an exporter input or automatic admission.

    Scan only literal workspace members, with bounded no-follow descriptor
    traversal. This does not infer include files, generated code or dependencies.
    """
    if tomllib is None:
        raise AssertionError("workspace inventory checks require Python 3.11 or newer")
    result = {"Cargo.toml"}
    visited = 0

    def walk(directory_fd, relative, depth):
        nonlocal visited
        if depth > 16:
            raise AssertionError("workspace inventory depth exceeded")
        with os.scandir(directory_fd) as entries:
            for entry in entries:
                visited += 1
                if visited > MAX_INVENTORY_ENTRIES:
                    raise AssertionError("workspace inventory size exceeded")
                # Generated/state trees are not checkout Rust build inputs.
                if entry.name in {"target", ".git", "__pycache__"}:
                    continue
                metadata = entry.stat(follow_symlinks=False)
                child_relative = relative + "/" + entry.name
                if stat.S_ISDIR(metadata.st_mode):
                    child_fd = os.open(entry.name, packet._DIRECTORY_FLAGS, dir_fd=directory_fd)
                    try:
                        walk(child_fd, child_relative, depth + 1)
                    finally:
                        os.close(child_fd)
                elif not stat.S_ISREG(metadata.st_mode):
                    raise AssertionError("workspace inventory contains a nonregular entry")
                elif entry.name == "Cargo.toml" or entry.name.endswith(".rs"):
                    result.add(child_relative)

    root_fd = packet._open_directory(root)
    try:
        manifest = tomllib.loads(packet._read_file(root_fd, "Cargo.toml").decode("utf-8"))
        members = manifest.get("workspace", {}).get("members")
        if (not isinstance(members, list) or not 1 <= len(members) <= 512
                or any(not isinstance(member, str)
                       or not (member.startswith("crates/")
                               or member in {"clients/linux-gtk4-rust-candidate", "clients/linux-candidate-model"})
                       or not packet._relative(member + "/Cargo.toml") for member in members)
                or len(set(members)) != len(members)):
            raise AssertionError("workspace inventory requires bounded literal members")
        for member in members:
            member_fd, leaf = packet._parent_fd(root_fd, member + "/Cargo.toml")
            try:
                walk(member_fd, member, 0)
            finally:
                os.close(member_fd)
            if member + "/" + leaf not in result:
                raise AssertionError("workspace member manifest is absent")
        for relative in DESKTOP_INPUTS:
            # Fixed helper/module/test closure, not Python/Rust source evaluation.
            packet._read_file(root_fd, relative)
        for relative in GTK_RUST_CANDIDATE_SOURCES:
            packet._read_file(root_fd, relative)
        for relative in NATIVE_PROFILE_LAUNCHER_SOURCES:
            packet._read_file(root_fd, relative)
        return result | DESKTOP_INPUTS | set(GTK_RUST_CANDIDATE_SOURCES) | set(NATIVE_PROFILE_LAUNCHER_SOURCES)
    finally:
        os.close(root_fd)


def require_checkout_inventory(root, listed):
    missing = checkout_build_inputs(root) - set(listed)
    if missing:
        raise AssertionError("checkout build inputs absent from explicit inventory: " + ", ".join(sorted(missing)))


class AlphaReviewInventoryTests(unittest.TestCase):
    def test_active_inventory_covers_tracked_client_and_carrier_sources(self):
        root = Path(__file__).resolve().parents[1]
        sources = set(packet._source_files((root / SOURCE_LIST).read_bytes()))
        root_fd = packet._open_directory(root)
        try:
            tracked = packet._alpha_checkout_sources(root, root_fd)
        finally:
            os.close(root_fd)
        self.assertEqual(tracked - sources, set())
        self.assertFalse(packet._relative("clients/wobbegong-secure/ui/private.json"))
        self.assertFalse(packet._relative("packaging/wobbegong-secure-linux/credentials.json"))
        self.assertFalse(packet._relative("packaging/wobbegong-secure-windows/credentials.ps1"))
        self.assertFalse(packet._relative("clients/wobbegong-android/res/xml/private.xml"))
        self.assertFalse(packet._relative("crates/wbg-daemon/tests/fixtures/private.zip.b64"))

    def test_create_refuses_an_omitted_alpha_source_before_allocating_output(self):
        root = Path(__file__).resolve().parents[1]
        inventory = json.loads((root / SOURCE_LIST).read_bytes())
        inventory["files"].remove("crates/wbg-daemon/src/bin/wbg/archive_zip.rs")
        incomplete = canonical(inventory)
        read_original = packet._read_file

        def read_with_omission(root_fd, path):
            if path == SOURCE_LIST:
                return incomplete
            return read_original(root_fd, path)

        with tempfile.TemporaryDirectory(prefix="wbg-review-omission-") as directory:
            output = Path(directory) / "packet"
            with (mock.patch.object(packet, "_read_file", side_effect=read_with_omission),
                  self.assertRaises(packet.PacketError)):
                packet.create_packet(root, output)
            self.assertFalse(output.exists())


class SecurityReviewPacketTests(unittest.TestCase):
    def setUp(self):
        for target in ("subprocess.Popen", "subprocess.run", "socket.socket", "socket.create_connection"):
            patcher = mock.patch(target, side_effect=AssertionError("packet tests must not launch processes or network"))
            patcher.start()
            self.addCleanup(patcher.stop)
        self.git_state = {"head": "a" * 40, "worktree_dirty": True}
        git = mock.patch.object(packet, "_git_state", side_effect=lambda _repo: self.git_state.copy())
        self.git = git.start()
        self.addCleanup(git.stop)

    @contextmanager
    def tree(self, *, extras=(EXAMPLE,)):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo, parent = root / "repo", root / "exports"
            repo.mkdir(mode=0o700)
            parent.mkdir(mode=0o700)
            paths = sorted((*REQUIRED, *extras))
            for relative in paths:
                path = repo / relative
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.write_bytes(b"synthetic source only\n")
                path.chmod(0o600)
            # Copying and verifying this file must never execute it.
            (repo / "scripts/security_review_packet.py").write_bytes(
                b"raise AssertionError('copied packet code must not execute')\n")
            self.write_list(repo, paths)
            yield repo, parent / "packet", paths

    @staticmethod
    def write_list(repo, paths):
        (repo / SOURCE_LIST).write_bytes(canonical({"schema": SOURCE_SCHEMA, "files": paths}) + b"\n")

    @staticmethod
    def manifest_file(output):
        return output / "manifest.json"

    @staticmethod
    def source_file(output, relative):
        return output / "source" / relative

    def read_manifest(self, output):
        return json.loads(self.manifest_file(output).read_bytes())

    def reseal(self, output, manifest):
        core = {key: value for key, value in manifest.items() if key != "snapshot_sha256"}
        manifest["snapshot_sha256"] = hashlib.sha256(canonical(core)).hexdigest()
        self.manifest_file(output).write_bytes(canonical(manifest) + b"\n")

    def assert_refused(self, operation):
        with self.assertRaises(packet.PacketError) as error:
            operation()
        message = str(error.exception)
        self.assertEqual(message, "security review packet refused")
        self.assertNotIn("/", message)
        self.assertNotIn("synthetic", message)
        self.assertNotIn("untrusted", message)
        self.assertLessEqual(len(message), 100)
        return message

    def verify_without_git(self, output):
        with mock.patch.object(packet, "_git_state", side_effect=AssertionError("verification must not inspect Git")):
            return packet.verify_packet(output)

    def test_roundtrip_has_exact_unreviewed_manifest_and_private_modes(self):
        self.assertEqual(packet.SOURCE_LIST, SOURCE_LIST)
        self.assertEqual(packet.REQUIRED_FILES, frozenset(REQUIRED))
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))
        self.assertEqual(packet.MAX_VISITED_ENTRIES, 4096)
        with self.tree() as (repo, output, paths):
            manifest = packet.create_packet(repo, output)
            self.assertEqual(manifest, self.verify_without_git(output))
            self.assertEqual(set(manifest), {"schema", "review_status", "production_authorization",
                                             "git", "files", "snapshot_sha256"})
            self.assertEqual(manifest["schema"], PACKET_SCHEMA)
            self.assertEqual(manifest["review_status"], "unreviewed")
            self.assertIs(manifest["production_authorization"], False)
            self.assertEqual(manifest["git"], self.git_state)
            self.assertEqual(manifest["files"], [
                {"path": relative, "size": len((repo / relative).read_bytes()),
                 "sha256": hashlib.sha256((repo / relative).read_bytes()).hexdigest()}
                for relative in paths
            ])
            core = {key: value for key, value in manifest.items() if key != "snapshot_sha256"}
            self.assertEqual(manifest["snapshot_sha256"], hashlib.sha256(canonical(core)).hexdigest())
            self.assertEqual(self.manifest_file(output).read_bytes(), canonical(manifest) + b"\n")
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            for path in output.rglob("*"):
                self.assertEqual(path.stat().st_mode & 0o777, 0o700 if path.is_dir() else 0o600)
            for relative in paths:
                self.assertEqual(self.source_file(output, relative).read_bytes(), (repo / relative).read_bytes())

    def test_identical_sources_and_git_metadata_produce_identical_packets(self):
        with self.tree() as (repo, first, _paths):
            second = first.parent / "second"
            self.assertEqual(packet.create_packet(repo, first), packet.create_packet(repo, second))
            self.assertEqual(self.manifest_file(first).read_bytes(), self.manifest_file(second).read_bytes())

    def test_exact_pidfd_sources_roundtrip_without_execution_or_authorization(self):
        self.assertEqual(packet.PIDFD_ANCILLARY_SOURCES, PIDFD_ANCILLARY_SOURCES)
        self.assertEqual(len(PIDFD_ANCILLARY_SOURCES), 10)
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES,
                          packet.MAX_MANIFEST_BYTES, packet.MAX_VISITED_ENTRIES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT, 256 * 1024, 4096))
        expected = PIDFD_ANCILLARY_SOURCES | PIDFD_ANCILLARY_SCRIPTS
        with self.tree(extras=expected) as (repo, output, paths):
            contents = {}
            for relative in sorted(expected):
                self.assertTrue(packet._relative(relative))
                if relative.endswith(".rs"):
                    content = b'compile_error!("packet sources must never be compiled");\n'
                elif relative.endswith(".py"):
                    content = b"raise AssertionError('packet sources must never execute')\n"
                else:
                    content = b"synthetic source only; no native or production authority\n"
                (repo / relative).write_bytes(content)
                contents[relative] = content
            manifest = packet.create_packet(repo, output)
            self.assertEqual(self.verify_without_git(output), manifest)
            self.assertEqual([entry["path"] for entry in manifest["files"]], paths)
            entries = {entry["path"]: entry for entry in manifest["files"]}
            for relative, content in contents.items():
                self.assertEqual(self.source_file(output, relative).read_bytes(), content)
                self.assertEqual(entries[relative], {
                    "path": relative, "size": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                })
                self.assertEqual(self.source_file(output, relative).stat().st_mode & 0o777, 0o600)
            self.assertEqual(manifest["review_status"], "unreviewed")
            self.assertIs(manifest["production_authorization"], False)

    def test_current_inventory_has_exact_twelve_pidfd_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = PIDFD_ANCILLARY_SOURCES | PIDFD_ANCILLARY_SCRIPTS
        actual = {path for path in listed
                  if path.startswith(("testing/pidfd_ancillary",
                                      "third_party/wobbegong-linux-pidfd-ancillary"))
                  or (path.startswith("scripts/") and "pidfd_ancillary" in path)}
        self.assertEqual(actual, expected)
        self.assertEqual(len(expected), 12)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))

    def test_pidfd_admission_refuses_siblings_prefixes_and_path_variants_before_reads(self):
        forbidden = [
            "testing/pidfd_ancillary/build.rs",
            "testing/pidfd_ancillary/src/lib.rs",
            "testing/pidfd_ancillary/src/sys.rs",
            "testing/pidfd_ancillary/src/extra.rs",
            "testing/pidfd_ancillary-other/Cargo.toml",
            "testing/pidfd_ancillary2/src/main.rs",
            "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/build.rs",
            "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/src/main.rs",
            "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/src/extra.rs",
            "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/PROVENANCE.v2.json",
            "third_party/wobbegong-linux-pidfd-ancillary-0.1.1/src/lib.rs",
            "third_party/wobbegong-linux-pidfd-ancillary-0.1.0-other/src/lib.rs",
        ]
        for relative in sorted(PIDFD_ANCILLARY_SOURCES):
            prefix, tail = relative.split("/", 1)
            forbidden.extend(("/" + relative, "./" + relative, relative + "/",
                              relative + ".bak", prefix + "//" + tail,
                              prefix + "/./" + tail, prefix + "/other/../" + tail,
                              relative.replace("/", "\\")))
        with self.tree(extras=PIDFD_ANCILLARY_SOURCES | PIDFD_ANCILLARY_SCRIPTS) as (repo, output, paths):
            for relative in forbidden:
                with self.subTest(relative=relative):
                    self.assertFalse(packet._relative(relative))
                    self.write_list(repo, sorted(paths + [relative]))
                    with mock.patch.object(packet, "_read_file", wraps=packet._read_file) as read:
                        self.assert_refused(lambda: packet.create_packet(repo, output))
                    read.assert_called_once_with(mock.ANY, SOURCE_LIST)
                    self.assertFalse(output.exists())

    def test_all_pidfd_sources_retain_link_parent_and_size_refusals(self):
        for relative in sorted(PIDFD_ANCILLARY_SOURCES):
            for shape in ("symlink", "hardlink", "parent-symlink", "oversized"):
                with self.subTest(relative=relative, shape=shape), \
                        self.tree(extras=PIDFD_ANCILLARY_SOURCES) as (repo, output, _paths):
                    manifest = packet.create_packet(repo, output)
                    self.assertEqual(self.verify_without_git(output), manifest)
                    source = repo / relative
                    if shape == "oversized":
                        source.write_bytes(b"x" * (FILE_LIMIT + 1))
                    elif shape == "parent-symlink":
                        parent = source.parent
                        moved = repo.parent / "detached-pidfd-sources"
                        parent.rename(moved)
                        parent.symlink_to(moved, target_is_directory=True)
                    else:
                        target = repo.parent / "external-pidfd-source"
                        target.write_bytes(source.read_bytes())
                        target.chmod(0o600)
                        source.unlink()
                        if shape == "symlink":
                            source.symlink_to(target)
                        else:
                            source.hardlink_to(target)
                    refused_output = output.parent / "refused-packet"
                    self.assert_refused(lambda: packet.create_packet(repo, refused_output))
                    self.assertFalse(refused_output.exists())
                    self.assertEqual(self.verify_without_git(output), manifest)

    def test_all_pidfd_packet_members_refuse_symlink_and_hardlink_substitution(self):
        for relative in sorted(PIDFD_ANCILLARY_SOURCES):
            for shape in ("symlink", "hardlink"):
                with self.subTest(relative=relative, shape=shape), \
                        self.tree(extras=PIDFD_ANCILLARY_SOURCES) as (repo, output, _paths):
                    manifest = packet.create_packet(repo, output)
                    self.assertEqual(self.verify_without_git(output), manifest)
                    source = self.source_file(output, relative)
                    target = repo.parent / "external-pidfd-packet-member"
                    target.write_bytes(source.read_bytes())
                    target.chmod(0o600)
                    source.unlink()
                    if shape == "symlink":
                        source.symlink_to(target)
                    else:
                        source.hardlink_to(target)
                    self.assert_refused(lambda: self.verify_without_git(output))

    def test_two_exact_hpke_sources_roundtrip_without_execution_or_authorization(self):
        with self.tree(extras=HPKE_SOURCES) as (repo, output, paths):
            contents = {
                HPKE_SOURCES[0]: b"#error synthetic packet source must never be compiled\n",
                HPKE_SOURCES[1]: b"synthetic packet text; not cryptographic evidence\n",
            }
            for relative, content in contents.items():
                self.assertTrue(packet._relative(relative))
                (repo / relative).write_bytes(content)
            manifest = packet.create_packet(repo, output)
            self.assertEqual(self.verify_without_git(output), manifest)
            self.assertEqual([entry["path"] for entry in manifest["files"]], paths)
            entries = {entry["path"]: entry for entry in manifest["files"]}
            for relative, content in contents.items():
                self.assertEqual(self.source_file(output, relative).read_bytes(), content)
                self.assertEqual(entries[relative], {
                    "path": relative, "size": len(content), "sha256": hashlib.sha256(content).hexdigest(),
                })
                self.assertEqual(self.source_file(output, relative).stat().st_mode & 0o777, 0o600)
            self.assertEqual(manifest["review_status"], "unreviewed")
            self.assertIs(manifest["production_authorization"], False)

    def test_exact_candidate_closure_copies_only_unreviewed_sources(self):
        expected_clients = {path for path in GTK_RUST_CANDIDATE_SOURCES
                            if path.startswith("clients/")}
        self.assertEqual(packet.GTK_RUST_CANDIDATE_SOURCES, expected_clients)
        self.assertEqual(len(expected_clients), 34)
        with self.tree(extras=GTK_RUST_CANDIDATE_SOURCES) as (repo, output, paths):
            manifest = packet.create_packet(repo, output)
            self.assertEqual(self.verify_without_git(output), manifest)
            self.assertEqual([entry["path"] for entry in manifest["files"]], paths)
            self.assertEqual(manifest["review_status"], "unreviewed")
            self.assertIs(manifest["production_authorization"], False)
            for relative in GTK_RUST_CANDIDATE_SOURCES:
                self.assertEqual(self.source_file(output, relative).read_bytes(),
                                 (repo / relative).read_bytes())

    def test_candidate_path_refusal_precedes_any_source_read(self):
        forbidden = [
            "clients/linux-gtk4-rust-candidate/build.rs",
            "clients/linux-gtk4-rust-candidate/src/new.rs",
            "clients/linux-gtk4-rust-candidate/state.json",
            "clients/linux-gtk4-rust-candidate/src/main.rs.bak",
            "clients/linux-gtk4-rust-candidate-other/Cargo.toml",
            "clients/linux-desktop-spike-fixture/fixture.v4.json",
            "clients/wobbegong-local/src/main.rs",
            "clients/*/Cargo.toml",
        ]
        for relative in GTK_RUST_CANDIDATE_SOURCES:
            if relative.startswith("clients/"):
                forbidden.extend(("/" + relative, "./" + relative, relative + "/",
                                  relative.replace("clients/", "clients//", 1),
                                  relative.replace("clients/", "clients/./", 1),
                                  relative.replace("clients/", "clients/other/../", 1),
                                  relative.replace("/", "\\")))
        with self.tree(extras=GTK_RUST_CANDIDATE_SOURCES) as (repo, output, paths):
            for relative in forbidden:
                with self.subTest(relative=relative):
                    self.assertFalse(packet._relative(relative))
                    self.write_list(repo, sorted(paths + [relative]))
                    with mock.patch.object(packet, "_read_file", wraps=packet._read_file) as read:
                        self.assert_refused(lambda: packet.create_packet(repo, output))
                    read.assert_called_once_with(mock.ANY, SOURCE_LIST)
                    self.assertFalse(output.exists())

    def test_candidate_and_embedded_fixture_links_cannot_be_copied(self):
        for relative in ("clients/linux-gtk4-rust-candidate/src/main.rs",
                         "clients/linux-desktop-spike-fixture/fixture.v3.json"):
            for kind in ("symlink", "hardlink", "parent-symlink"):
                with self.subTest(relative=relative, kind=kind), self.tree(
                        extras=GTK_RUST_CANDIDATE_SOURCES) as (repo, output, _paths):
                    path = repo / relative
                    if kind == "parent-symlink":
                        parent = path.parent
                        moved = parent.with_name(parent.name + "-retained")
                        parent.rename(moved)
                        parent.symlink_to(moved.name, target_is_directory=True)
                    else:
                        target = repo / "synthetic-link-target"
                        target.write_bytes(b"synthetic link target, never executed\n")
                        path.unlink()
                        if kind == "symlink":
                            path.symlink_to(target)
                        else:
                            os.link(target, path)
                    self.assert_refused(lambda: packet.create_packet(repo, output))
                    self.assertFalse(self.manifest_file(output).exists())

    def test_hpke_admissions_do_not_admit_siblings_gui_suffix_or_path_variants(self):
        forbidden = [
            "testing/crypto_interop/other.c", "testing/crypto_interop/other.txt",
            "testing/crypto_interop/path_hpke_openssl.txt", "testing/crypto_interop/path_hpke.v1.c",
            "testing/crypto_interop/path_hpke.v2.txt", "testing/crypto_interop/path_hpke_openssl.cc",
            "testing/crypto_interop/path_hpke_openssl.c.bak", "testing/crypto_interop/path_hpke.v1.txt.md",
            "testing/crypto_interop/nested/path_hpke_openssl.c",
            "testing/gui_api/protocol.py", "testing/gui_api/path_hpke.v1.txt",
        ]
        for relative in HPKE_SOURCES:
            forbidden.extend(("/" + relative, "./" + relative, relative + "/",
                              relative.replace("testing/", "testing//", 1),
                              relative.replace("testing/", "testing/./", 1),
                              relative.replace("testing/", "testing/other/../", 1),
                              relative.replace("crypto_interop/", "crypto_interop/../crypto_interop/", 1),
                              relative.replace("/", "\\")))
        for relative in forbidden:
            with self.subTest(relative=relative), self.tree(extras=HPKE_SOURCES) as (repo, output, paths):
                self.assertFalse(packet._relative(relative))
                self.write_list(repo, sorted(paths + [relative]))
                with mock.patch.object(packet, "_read_file", wraps=packet._read_file) as read:
                    self.assert_refused(lambda: packet.create_packet(repo, output))
                # Refusal must be path admission, not a missing-file false positive.
                read.assert_called_once_with(mock.ANY, SOURCE_LIST)
                self.assertFalse(self.manifest_file(output).exists())

    def test_wayland_connection_admits_exact_four_sources_only(self):
        for relative in WAYLAND_SOURCES:
            self.assertTrue(packet._relative(relative))
        forbidden = (
            "testing/wayland_connection/src/extra.rs",
            "testing/wayland_connection/Cargo.toml.bak",
            "testing/wayland_connection/src/main.rs.bak",
            "testing/wayland_connection/nested/main.rs",
            "testing/wayland_connection/../wayland_connection/src/main.rs",
            "testing/wayland_connection/./src/main.rs",
            "testing/wayland_connection/src/../README.md",
            "testing/wayland_connection/src/main.py",
            "testing/gui_api/wayland_connection.rs",
        )
        for relative in forbidden:
            with self.subTest(relative=relative):
                self.assertFalse(packet._relative(relative))

    def test_gtk_display_connection_admits_exact_two_sources_only(self):
        for relative in GTK_DISPLAY_SOURCES:
            self.assertTrue(packet._relative(relative))
        for relative in (
            "testing/gtk_display_connection/probe.rs",
            "testing/gtk_display_connection/probe.c.bak",
            "testing/gtk_display_connection/nested/probe.c",
            "testing/gtk_display_connection/../gtk_display_connection/probe.c",
            "testing/gtk_display_connection/./probe.c",
            "testing/gtk_display_connection/src/probe.c",
            "testing/gui_api/probe.c",
        ):
            with self.subTest(relative=relative):
                self.assertFalse(packet._relative(relative))

    def test_gtk_inherited_display_admits_exact_two_sources_only(self):
        for relative in GTK_INHERITED_SOURCES:
            self.assertTrue(packet._relative(relative))
        for relative in (
            "testing/gtk_inherited_display/probe.rs",
            "testing/gtk_inherited_display/probe.c.bak",
            "testing/gtk_inherited_display/nested/probe.c",
            "testing/gtk_inherited_display/../gtk_inherited_display/probe.c",
            "testing/gtk_inherited_display/./probe.c",
            "testing/gtk_inherited_display/src/probe.c",
            "testing/gtk_inherited_display/other.md",
            "testing/gui_api/gtk_inherited_display/probe.c",
        ):
            with self.subTest(relative=relative):
                self.assertFalse(packet._relative(relative))

    def test_gtk_owned_display_admits_exact_three_sources_only(self):
        for relative in GTK_OWNED_SOURCES:
            self.assertTrue(packet._relative(relative))
        for relative in (
            "testing/gtk_owned_display/gtk-4.22.5-owned-fd.patch",
            "testing/gtk_owned_display/gtk-4.22.4-owned-fd.patch.bak",
            "testing/gtk_owned_display/libgtk-4.so",
            "testing/gtk_owned_display/nested/probe.c",
            "testing/gtk_owned_display/../gtk_owned_display/probe.c",
            "testing/gtk_owned_display/./probe.c",
            "testing/gtk_owned_display/other.md",
            "testing/gtk_owned_display/gtk-4.22.4/gdk/wayland/gdkdisplay-wayland.c",
        ):
            with self.subTest(relative=relative):
                self.assertFalse(packet._relative(relative))

    def test_exact_hpke_sources_retain_link_parent_and_size_refusals(self):
        for relative in HPKE_SOURCES:
            for shape in ("symlink", "hardlink", "parent-symlink", "oversized"):
                with self.subTest(relative=relative, shape=shape), \
                        self.tree(extras=HPKE_SOURCES) as (repo, output, _paths):
                    manifest = packet.create_packet(repo, output)
                    self.assertEqual(self.verify_without_git(output), manifest)
                    source = repo / relative
                    if shape == "oversized":
                        source.write_bytes(b"x" * (FILE_LIMIT + 1))
                    elif shape == "parent-symlink":
                        parent = source.parent
                        moved = repo.parent / "detached-hpke-sources"
                        parent.rename(moved)
                        parent.symlink_to(moved, target_is_directory=True)
                    else:
                        target = repo.parent / "external-hpke-source"
                        target.write_bytes(source.read_bytes())
                        source.unlink()
                        if shape == "symlink":
                            source.symlink_to(target)
                        else:
                            source.hardlink_to(target)
                    refused_output = output.parent / "refused-packet"
                    self.assert_refused(lambda: packet.create_packet(repo, refused_output))
                    self.assertFalse(self.manifest_file(refused_output).exists())
                    # The previously completed snapshot remains independent.
                    self.assertEqual(self.verify_without_git(output), manifest)

    def test_exact_hpke_packet_members_cannot_be_replaced_with_links(self):
        for relative in HPKE_SOURCES:
            for shape in ("symlink", "hardlink"):
                with self.subTest(relative=relative, shape=shape), \
                        self.tree(extras=HPKE_SOURCES) as (repo, output, _paths):
                    manifest = packet.create_packet(repo, output)
                    self.assertEqual(self.verify_without_git(output), manifest)
                    source = self.source_file(output, relative)
                    target = repo.parent / "external-packet-member"
                    target.write_bytes(source.read_bytes())
                    source.unlink()
                    if shape == "symlink":
                        source.symlink_to(target)
                    else:
                        source.hardlink_to(target)
                    self.assert_refused(lambda: self.verify_without_git(output))

    def test_exact_olm_helper_roundtrips_without_execution_or_authorization(self):
        with self.tree(extras=(OLM_SOURCE,)) as (repo, output, paths):
            source = repo / OLM_SOURCE
            source.write_bytes(b"raise AssertionError('packet copy must not execute')\n")
            manifest = packet.create_packet(repo, output)
            self.assertEqual(self.verify_without_git(output), manifest)
            self.assertEqual([entry["path"] for entry in manifest["files"]], paths)
            copied = self.source_file(output, OLM_SOURCE)
            self.assertEqual(copied.read_bytes(), source.read_bytes())
            self.assertEqual(copied.stat().st_mode & 0o777, 0o600)
            self.assertEqual(manifest["review_status"], "unreviewed")
            self.assertIs(manifest["production_authorization"], False)

    def test_olm_helper_lookalikes_and_gui_paths_refuse_before_reads(self):
        forbidden = (
            "testing/crypto_interop/olm_reference.c",
            "testing/crypto_interop/olm_reference.py.bak",
            "testing/crypto_interop/olm_reference_v2.py",
            "testing/crypto_interop/nested/olm_reference.py",
            "testing/crypto_interop/olm_reference/../olm_reference.py",
            "testing/gui_api/olm_reference.py",
        )
        for relative in forbidden:
            with self.subTest(relative=relative), self.tree(extras=(OLM_SOURCE,)) as (repo, output, paths):
                self.assertFalse(packet._relative(relative))
                self.write_list(repo, sorted(paths + [relative]))
                with mock.patch.object(packet, "_read_file", wraps=packet._read_file) as read:
                    self.assert_refused(lambda: packet.create_packet(repo, output))
                read.assert_called_once_with(mock.ANY, SOURCE_LIST)
                self.assertFalse(self.manifest_file(output).exists())

    def test_exact_olm_helper_link_and_size_refusals_preserve_previous_packet(self):
        for shape in ("symlink", "hardlink", "oversized"):
            with self.subTest(shape=shape), self.tree(extras=(OLM_SOURCE,)) as (repo, output, _paths):
                manifest = packet.create_packet(repo, output)
                self.assertEqual(self.verify_without_git(output), manifest)
                source = repo / OLM_SOURCE
                if shape == "oversized":
                    source.write_bytes(b"x" * (FILE_LIMIT + 1))
                else:
                    target = repo.parent / "external-olm-source"
                    target.write_bytes(source.read_bytes())
                    source.unlink()
                    if shape == "symlink":
                        source.symlink_to(target)
                    else:
                        source.hardlink_to(target)
                refused_output = output.parent / "refused-olm-packet"
                self.assert_refused(lambda: packet.create_packet(repo, refused_output))
                self.assertFalse(self.manifest_file(refused_output).exists())
                self.assertEqual(self.verify_without_git(output), manifest)

    def test_clean_dirty_and_both_git_object_lengths_are_disclosed(self):
        with self.tree() as (repo, output, _paths):
            for size in (40, 64):
                for dirty in (False, True):
                    with self.subTest(size=size, dirty=dirty):
                        self.git_state = {"head": "b" * size, "worktree_dirty": dirty}
                        destination = output.parent / f"packet-{size}-{dirty}"
                        manifest = packet.create_packet(repo, destination)
                        self.assertEqual(manifest["git"], self.git_state)
                        self.assertEqual(self.verify_without_git(destination), manifest)

    def test_every_required_file_is_required_by_source_list(self):
        for missing in REQUIRED:
            with self.subTest(missing=missing), self.tree() as (repo, output, paths):
                self.write_list(repo, [relative for relative in paths if relative != missing])
                self.assert_refused(lambda: packet.create_packet(repo, output))
                self.assertFalse(self.manifest_file(output).exists())

    def test_missing_source_and_missing_list_refuse_without_completed_packet(self):
        for missing in (EXAMPLE, SOURCE_LIST):
            with self.subTest(missing=missing), self.tree() as (repo, output, _paths):
                (repo / missing).unlink()
                self.assert_refused(lambda: packet.create_packet(repo, output))
                self.assertFalse(self.manifest_file(output).exists())

    def test_source_list_requires_exact_shape_unique_sorted_paths_and_strict_json(self):
        with self.tree() as (repo, output, paths):
            valid = {"schema": SOURCE_SCHEMA, "files": paths}
            malformed = [
                b"", b"{", canonical([]),
                canonical({**valid, "extra": False}),
                canonical({"schema": "other", "files": paths}),
                canonical({"schema": SOURCE_SCHEMA, "files": list(reversed(paths))}),
                canonical({"schema": SOURCE_SCHEMA, "files": sorted(paths + [EXAMPLE])}),
                canonical({"schema": SOURCE_SCHEMA, "files": "crates/example/src/lib.rs"}),
                canonical({"schema": SOURCE_SCHEMA, "files": [*paths, None]}),
                b'{"schema":"wrong","schema":' + canonical(SOURCE_SCHEMA) + b',"files":' + canonical(paths) + b'}',
            ]
            for index, content in enumerate(malformed):
                with self.subTest(index=index):
                    (repo / SOURCE_LIST).write_bytes(content)
                    destination = output.parent / f"invalid-{index}"
                    self.assert_refused(lambda: packet.create_packet(repo, destination))
                    self.assertFalse(self.manifest_file(destination).exists())

    def test_disallowed_paths_are_refused_before_attempting_to_read_them(self):
        forbidden = ("../outside", "/absolute", "crates/../Cargo.toml", "crates/./item",
                     "crates//item", "crates\\item", "crates/.hidden/item", ".git/config",
                     "docs/.env", "state/store.db", "target/debug/app", "clients/app.py",
                     "untrusted.txt", "docs/item\nnext", "", "docs/")
        for relative in forbidden:
            with self.subTest(relative=relative), self.tree() as (repo, output, paths):
                self.write_list(repo, sorted(paths + [relative]))
                with mock.patch.object(packet, "_read_file", wraps=packet._read_file) as read:
                    self.assert_refused(lambda: packet.create_packet(repo, output))
                # Nonexistence must not accidentally satisfy path-admission tests.
                read.assert_called_once_with(mock.ANY, SOURCE_LIST)
                self.assertFalse(self.manifest_file(output).exists())

    def test_source_file_and_parent_links_or_nonregular_files_are_refused(self):
        for shape in ("symlink", "dangling", "hardlink", "directory", "fifo", "parent-symlink"):
            with self.subTest(shape=shape), self.tree() as (repo, output, _paths):
                source = repo / EXAMPLE
                if shape == "parent-symlink":
                    parent = source.parent
                    moved = repo.parent / "detached-sources"
                    parent.rename(moved)
                    parent.symlink_to(moved, target_is_directory=True)
                else:
                    source.unlink()
                    target = repo.parent / "external-source"
                    if shape in ("symlink", "hardlink"):
                        target.write_bytes(b"synthetic source only\n")
                    if shape in ("symlink", "dangling"):
                        source.symlink_to(target)
                    elif shape == "hardlink":
                        source.hardlink_to(target)
                    elif shape == "directory":
                        source.mkdir()
                    else:
                        os.mkfifo(source, 0o600)
                self.assert_refused(lambda: packet.create_packet(repo, output))
                self.assertFalse(self.manifest_file(output).exists())

    def test_output_requires_missing_absolute_path_outside_repo_and_private_parent(self):
        with self.tree() as (repo, output, _paths):
            for index, destination in enumerate((Path("relative-packet"), repo / "packet",
                                                 output.parent / "missing" / "packet")):
                with self.subTest(index=index):
                    self.assert_refused(lambda: packet.create_packet(repo, destination))
            output.parent.chmod(0o755)
            self.assert_refused(lambda: packet.create_packet(repo, output))
            self.assertFalse(output.exists())

    def test_existing_output_file_directory_and_links_are_preserved(self):
        for shape in ("file", "directory", "symlink", "dangling", "hardlink"):
            with self.subTest(shape=shape), self.tree() as (repo, output, _paths):
                target = output.parent / "retained-target"
                if shape == "directory":
                    output.mkdir(mode=0o700)
                    (output / "retained").write_bytes(b"keep unchanged")
                elif shape == "file":
                    output.write_bytes(b"keep unchanged")
                else:
                    if shape != "dangling":
                        target.write_bytes(b"keep unchanged")
                    if shape == "hardlink":
                        output.hardlink_to(target)
                    else:
                        output.symlink_to(target)
                before = output.lstat()
                self.assert_refused(lambda: packet.create_packet(repo, output))
                self.assertEqual(output.lstat(), before)
                if shape == "directory":
                    self.assertEqual((output / "retained").read_bytes(), b"keep unchanged")
                elif shape != "dangling":
                    self.assertEqual(output.read_bytes(), b"keep unchanged")

    def test_symlinked_output_parent_is_refused_without_writing_target(self):
        with self.tree() as (repo, output, _paths):
            link = repo.parent / "export-link"
            link.symlink_to(output.parent, target_is_directory=True)
            self.assert_refused(lambda: packet.create_packet(repo, link / "packet"))
            self.assertEqual(list(output.parent.iterdir()), [])

    def test_file_and_total_source_size_limits_have_valid_small_positive_control(self):
        for limit in ("file", "total"):
            with self.subTest(limit=limit), self.tree(extras=tuple(f"crates/example/source-{i}.rs" for i in range(9))) as (repo, output, paths):
                packet.create_packet(repo, output)
                extras = [relative for relative in paths if relative.startswith("crates/")]
                if limit == "file":
                    (repo / extras[0]).write_bytes(b"x" * (FILE_LIMIT + 1))
                else:
                    for relative in extras[:8]:
                        (repo / relative).write_bytes(b"x" * FILE_LIMIT)
                    self.assertGreater(sum((repo / relative).stat().st_size for relative in paths), TOTAL_LIMIT)
                destination = output.parent / "oversized"
                self.assert_refused(lambda: packet.create_packet(repo, destination))
                self.assertFalse(self.manifest_file(destination).exists())

    def test_previous_512_source_packet_remains_verifiable_without_rewriting(self):
        extras = tuple(f"crates/example/file-{index:03}.rs" for index in range(512 - len(REQUIRED)))
        with self.tree(extras=extras) as (repo, output, paths):
            self.assertEqual(len(paths), 512)
            with mock.patch.object(packet, "MAX_FILES", 512):
                original = packet.create_packet(repo, output)
            before = self.manifest_file(output).read_bytes()
            self.assertEqual(self.verify_without_git(output), original)
            self.assertEqual(self.manifest_file(output).read_bytes(), before)

    def test_contact_prompt_process_and_surface_have_exact_fourteen_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            "crates/secure-endpoint/src/integration_evidence/native_contact_prompt.rs",
            "crates/secure-endpoint/src/bin/contact-prompt-peer-fixture.rs",
            "crates/secure-client-gtk-control/src/contact_prompt.rs",
            "crates/secure-client-gtk-control/src/bin/contact-comparison-prompt.rs",
            "crates/secure-client-gtk-control/tests/support/gtk-contact-comparison.rs",
        } | {"crates/secure-endpoint/src/integration_evidence/native_contact_prompt/" + name + ".rs"
             for name in ("protocol", "protocol_tests", "clock", "bootstrap", "parent", "entry", "process_tests", "invite_time", "invite_time_tests")}
        actual = {path for path in listed if "native_contact_prompt" in path or path in expected}
        self.assertEqual(actual, expected)
        self.assertEqual(len(listed), 1410)
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_native_contact_time_lifecycle_has_one_exact_source(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "native_contact_time" in path], [
            "crates/secure-endpoint/src/integration_evidence/native_contact_time_lifecycle_tests.rs",
        ])

    def test_fixed_contact_commit_has_exact_implementation_and_component_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/native_profile_contact_commit" in path
                          or path.endswith("/owned_contact_confirmation_tests.rs")], [
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_commit.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_commit_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/owned_contact_confirmation_tests.rs",
        ])

    def test_contact_intent_journal_has_exact_three_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/contact_intent" in path], [
            "crates/secure-repository/src/contact_intent.rs",
            "crates/secure-repository/src/contact_intent_codec.rs",
            "crates/secure-repository/src/contact_intent_tests.rs",
        ])

    def test_native_contact_journal_has_exact_three_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = [
            "crates/secure-endpoint/src/integration_evidence/contact_confirmation_intent.rs",
            "crates/secure-endpoint/src/integration_evidence/contact_confirmation_intent_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_journal_tests.rs",
        ]
        self.assertEqual([path for path in listed if "/contact_confirmation_intent" in path
                          or "/native_profile_contact_journal" in path], expected)
        self.assertEqual(len(listed), 1410)

    def test_late_custody_write_has_exact_six_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/platform/external_write" in path
                          or path.endswith("/platform/late_write_tests.rs")], [
            "crates/secure-repository-linux/src/platform/external_write.rs",
            "crates/secure-repository-linux/src/platform/external_write_live_tests.rs",
         "crates/secure-repository-linux/src/platform/external_write_terminal_live_tests.rs",
         "crates/secure-repository-linux/src/platform/external_write_tests.rs",
            "crates/secure-repository-linux/src/platform/external_write_witness.rs",
         "crates/secure-repository-linux/src/platform/late_write_tests.rs",
        ])

    def test_composed_native_contact_has_exact_four_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/native_profile_contact_native_" in path
                          or path.endswith("/run_native_contact_tests.py")
                          or path.endswith("/test_run_native_contact_tests.py")], [
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_native_fixture.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_native_tests.rs",
            "scripts/run_native_contact_tests.py",
            "scripts/test_run_native_contact_tests.py",
        ])

    def test_contact_journal_intake_has_exact_two_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/core_contact_journal_request" in path], [
            "crates/secure-client-session/src/core_contact_journal_request.rs",
            "crates/secure-client-session/src/core_contact_journal_request_tests.rs",
        ])

    def test_native_journal_read_has_exact_four_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/core_contact_journal_reservation" in path
                          or path.endswith(("/native_profile_journal.rs", "/native_profile_journal_tests.rs"))], [
            "crates/secure-client-session/src/core_contact_journal_reservation.rs",
            "crates/secure-client-session/src/core_contact_journal_reservation_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_journal.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_journal_tests.rs",
        ])

    def test_journal_delivery_has_exact_four_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/core_contact_journal_delivery" in path
                          or "/native_profile_journal_delivery" in path], [
            "crates/secure-client-session/src/core_contact_journal_delivery.rs",
            "crates/secure-client-session/src/core_contact_journal_delivery_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_journal_delivery.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_journal_delivery_tests.rs",
        ])

    def test_journal_continuation_has_exact_four_sources(self):
        root = Path(__file__).resolve().parents[1]
        listed = json.loads((root / "docs/security-review/source-files.v1.json").read_text())["files"]
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/core_contact_journal_continuation" in path
                          or "/native_profile_journal_continuation" in path], [
            "crates/secure-client-session/src/core_contact_journal_continuation.rs",
            "crates/secure-client-session/src/core_contact_journal_continuation_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_journal_continuation.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_journal_continuation_tests.rs",
        ])

    def test_supervised_journal_consumer_has_exact_two_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/native_client_journal" in path], [
            "crates/secure-endpoint/src/integration_evidence/native_client_journal.rs",
            "crates/secure-endpoint/src/integration_evidence/native_client_journal_tests.rs",
        ])

    def test_abandonment_preview_intake_has_exact_two_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "/core_contact_abandonment_request" in path], [
            "crates/secure-client-session/src/core_contact_abandonment_request.rs",
            "crates/secure-client-session/src/core_contact_abandonment_request_tests.rs",
        ])

    def test_current_inventory_lists_exact_abandonment_preflight_tests(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if path.endswith((
            "/contact_abandonment_preflight_tests.rs", "/native_profile_contact_preflight_tests.rs"))], [
            "crates/secure-endpoint/src/integration_evidence/contact_abandonment_preflight_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_preflight_tests.rs",
        ])

    def test_current_inventory_lists_exact_retained_abandonment_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = [
            'crates/secure-client-session/src/core_contact_abandonment_resources.rs',
            'crates/secure-client-session/src/core_contact_abandonment_resources_tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_profile_journal_abandonment.rs',
            'crates/secure-endpoint/src/integration_evidence/native_profile_journal_abandonment_tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_snapshot_fence.rs',
            'crates/secure-endpoint/src/integration_evidence/native_snapshot_fence_tests.rs',
        ]
        suffixes = tuple('/' + Path(path).name for path in expected)
        self.assertEqual([path for path in listed if path.endswith(suffixes)], expected)
        self.assertEqual(len(listed), 1410)

    def test_current_inventory_lists_exact_abandonment_preview_delivery_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = [
            'crates/secure-client-session/src/core_contact_abandonment_delivery.rs',
            'crates/secure-client-session/src/core_contact_abandonment_delivery_tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_delivery.rs',
            'crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_delivery_tests.rs',
        ]
        suffixes = tuple('/' + Path(path).name for path in expected)
        self.assertEqual([path for path in listed if path.endswith(suffixes)], expected)
        self.assertEqual(len(listed), 1410)

    def test_current_inventory_lists_exact_abandonment_confirmation_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = [
            "crates/secure-client-session/src/core_contact_abandonment_confirmation.rs",
            "crates/secure-client-session/src/core_contact_abandonment_confirmation_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_confirmation.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_confirmation_tests.rs",
        ]
        suffixes = tuple("/" + Path(path).name for path in expected)
        self.assertEqual([path for path in listed if path.endswith(suffixes)], expected)
        self.assertEqual(len(listed), 1410)

    def test_current_inventory_lists_exact_authentication_host_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            'crates/secure-endpoint/src/integration_evidence/native_authentication/ceremony_host.rs',
            'crates/secure-endpoint/src/integration_evidence/native_authentication/ceremony_host/protocol.rs',
            'crates/secure-endpoint/src/integration_evidence/native_authentication/ceremony_host/parent.rs',
            'crates/secure-endpoint/src/integration_evidence/native_authentication/ceremony_host/entry.rs',
            'crates/secure-endpoint/src/integration_evidence/native_authentication/ceremony_host/tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_authentication/prompt/host_peer_fixture.rs',
            'crates/secure-endpoint/src/bin/authentication-ceremony-host.rs',
            'crates/secure-endpoint/src/bin/authentication-prompt-peer-fixture.rs',
        }
        observed = {p for p in listed if "ceremony_host" in p or "host_peer_fixture" in p
                    or p.endswith("authentication-ceremony-host.rs")
                    or p.endswith("authentication-prompt-peer-fixture.rs")}
        self.assertEqual(observed, expected)
        self.assertEqual(len(listed), 1410)

    def test_current_inventory_lists_exact_supervised_authentication_host_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            'crates/secure-client-session/src/authentication_host_backing.rs',
            'crates/secure-client-session/src/authentication_host_backing_tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_credential_host.rs',
            'crates/secure-endpoint/src/integration_evidence/native_credential_host_tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_logind/credential_host_fixture_tests.rs',
        }
        observed = {p for p in listed if "authentication_host_backing" in p or "credential_host" in p}
        self.assertEqual(observed, expected)
        self.assertEqual(len(listed), 1410)

    def test_current_inventory_lists_exact_fresh_authentication_ownership_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            'crates/secure-client-session/src/authentication_worker_backing.rs',
            'crates/secure-client-session/src/authentication_worker_backing_tests.rs',
            'crates/secure-client-session/src/core_contact_authentication_backing.rs',
            'crates/secure-client-session/src/core_contact_authentication_backing_tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_unlock_attempt_charged_tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_authentication_backing_tests.rs',
        }
        observed = {p for p in listed if any(part in p for part in (
            'authentication_worker_backing', 'core_contact_authentication_backing',
            'native_unlock_attempt_charged', 'native_profile_abandonment_authentication_backing'))}
        self.assertEqual(observed, expected)
        self.assertEqual(len(listed), 1410)

    def test_current_inventory_lists_exact_fresh_abandonment_authentication_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            'crates/secure-endpoint/src/integration_evidence/native_abandonment_authentication.rs',
            'crates/secure-endpoint/src/integration_evidence/native_abandonment_authentication_tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_authentication.rs',
            'crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_authentication_tests.rs',
        }
        observed = {p for p in listed if p.rsplit('/', 1)[-1] in {
            'native_abandonment_authentication.rs', 'native_abandonment_authentication_tests.rs',
            'native_profile_abandonment_authentication.rs', 'native_profile_abandonment_authentication_tests.rs',
        }}
        self.assertEqual(observed, expected)
        self.assertEqual(len(listed), 1410)

    def test_current_inventory_lists_exact_abandonment_composition_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            'crates/secure-endpoint/src/bin/client-abandonment-peer-fixture.rs',
            'crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_composition_tests.rs',
            'crates/secure-endpoint/src/integration_evidence/native_logind/abandonment_fixture_source.rs',
            'crates/secure-endpoint/src/integration_evidence/native_abandonment_counter_tests.rs',
            'scripts/run_native_abandonment_composition_tests.py',
            'scripts/test_native_abandonment_harness.py',
        }
        names = {path.rsplit('/', 1)[-1] for path in expected}
        self.assertEqual({path for path in listed if path.rsplit('/', 1)[-1] in names}, expected)
        self.assertEqual(len(listed), 1410)

    def test_abandonment_consent_adds_exact_bounded_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            "crates/secure-endpoint/src/integration_evidence/native_authentication/abandonment.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication/abandonment_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication/prompt/abandonment_peer_fixture.rs",
            "crates/secure-endpoint/src/bin/authentication-abandonment-peer-fixture.rs",
            "crates/secure-client-gtk-control/src/authentication_prompt/abandonment.rs",
        }
        selected = {p for p in listed if ("native_authentication/" in p and "abandonment" in p)
                    or p.endswith("authentication-abandonment-peer-fixture.rs")
                    or p.endswith("authentication_prompt/abandonment.rs")}
        self.assertEqual(selected, expected)
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_abandonment_dispatch_has_exact_three_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([p for p in listed if "/native_client_abandonment" in p
                          or p.endswith("/native_profile_abandonment_dispatch_tests.rs")], [
            "crates/secure-endpoint/src/integration_evidence/native_client_abandonment.rs",
            "crates/secure-endpoint/src/integration_evidence/native_client_abandonment_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_dispatch_tests.rs",
        ])
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_abandonment_finish_has_exact_seven_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([p for p in listed if "abandonment_finish" in p
                          or "abandonment_repeat" in p or "abandonment-repeat-peer" in p
                          or p.endswith("/fixtures/client-abandonment-outcome-peer.rs")], [
            "crates/secure-client-session/src/core_contact_abandonment_finish_tests.rs",
            "crates/secure-endpoint/src/bin/client-abandonment-repeat-peer-fixture.rs",
            "crates/secure-endpoint/src/bin/fixtures/client-abandonment-outcome-peer.rs",
            "crates/secure-endpoint/src/integration_evidence/native_abandonment_repeat_counter_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_finish.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_finish_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_repeat_tests.rs",
        ])
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_file_count_accepts_1410_and_refuses_1411_existing_sources(self):
        extras = tuple(f"crates/example/file-{index:03}.rs" for index in range(1410 - len(REQUIRED)))
        with self.tree(extras=extras) as (repo, output, paths):
            self.assertEqual(len(paths), 1410)
            manifest = packet.create_packet(repo, output)
            self.assertEqual(len(manifest["files"]), 1410)
            self.assertEqual(self.verify_without_git(output), manifest)
            extra = "crates/example/over-limit.rs"
            (repo / extra).write_bytes(b"synthetic source only\n")
            self.write_list(repo, sorted(paths + [extra]))
            self.assert_refused(lambda: packet.create_packet(repo, output.parent / "too-many"))
            self.assertEqual(self.verify_without_git(output), manifest)

            # Supply a coherent larger packet, not merely a bad hash or an
            # unlisted extra file, so verification must enforce the count cap.
            extra_content = (repo / extra).read_bytes()
            self.source_file(output, extra).write_bytes(extra_content)
            self.source_file(output, extra).chmod(0o600)
            source_list = (repo / SOURCE_LIST).read_bytes()
            self.source_file(output, SOURCE_LIST).write_bytes(source_list)
            for entry in manifest["files"]:
                if entry["path"] == SOURCE_LIST:
                    entry["size"] = len(source_list)
                    entry["sha256"] = hashlib.sha256(source_list).hexdigest()
            manifest["files"].append({
                "path": extra, "size": len(extra_content),
                "sha256": hashlib.sha256(extra_content).hexdigest(),
            })
            manifest["files"].sort(key=lambda entry: entry["path"])
            self.reseal(output, manifest)
            self.assertEqual(len(manifest["files"]), 1411)
            self.assertEqual(json.loads(source_list)["files"],
                             [entry["path"] for entry in manifest["files"]])
            # This bounded positive control proves all other packet predicates
            # hold. The real limit immediately below remains 1410.
            with mock.patch.object(packet, "MAX_FILES", 1411):
                self.assertEqual(self.verify_without_git(output), manifest)
            self.assert_refused(lambda: self.verify_without_git(output))

    def test_current_inventory_lists_exact_history_ingress_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([name for name in listed if "/core_history_ingress" in name], [
            "crates/secure-client-session/src/core_history_ingress.rs",
            "crates/secure-client-session/src/core_history_ingress_tests.rs",
        ])

    def test_current_inventory_lists_exact_contact_request_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([name for name in listed if "/core_contact_" in name], [
            "crates/secure-client-session/src/core_contact_abandonment_confirmation.rs",
            "crates/secure-client-session/src/core_contact_abandonment_confirmation_tests.rs",
            "crates/secure-client-session/src/core_contact_abandonment_delivery.rs",
            "crates/secure-client-session/src/core_contact_abandonment_delivery_tests.rs",
            "crates/secure-client-session/src/core_contact_abandonment_finish_tests.rs",
            "crates/secure-client-session/src/core_contact_abandonment_outcome.rs",
            "crates/secure-client-session/src/core_contact_abandonment_outcome_tests.rs",
            "crates/secure-client-session/src/core_contact_abandonment_request.rs",
            "crates/secure-client-session/src/core_contact_abandonment_request_tests.rs",
            "crates/secure-client-session/src/core_contact_abandonment_resources.rs",
            "crates/secure-client-session/src/core_contact_abandonment_resources_tests.rs",
            "crates/secure-client-session/src/core_contact_abandonment_retirement.rs",
            "crates/secure-client-session/src/core_contact_abandonment_retirement_tests.rs",
            "crates/secure-client-session/src/core_contact_authentication_backing.rs",
            "crates/secure-client-session/src/core_contact_authentication_backing_tests.rs",
            "crates/secure-client-session/src/core_contact_confirmation.rs",
            "crates/secure-client-session/src/core_contact_confirmation_tests.rs",
            "crates/secure-client-session/src/core_contact_delivery.rs",
            "crates/secure-client-session/src/core_contact_delivery_tests.rs",
            "crates/secure-client-session/src/core_contact_invitation.rs",
            "crates/secure-client-session/src/core_contact_invitation_tests.rs",
            "crates/secure-client-session/src/core_contact_journal_continuation.rs",
            "crates/secure-client-session/src/core_contact_journal_continuation_tests.rs",
            "crates/secure-client-session/src/core_contact_journal_delivery.rs",
            "crates/secure-client-session/src/core_contact_journal_delivery_tests.rs",
            "crates/secure-client-session/src/core_contact_journal_request.rs",
            "crates/secure-client-session/src/core_contact_journal_request_tests.rs",
            "crates/secure-client-session/src/core_contact_journal_reservation.rs",
            "crates/secure-client-session/src/core_contact_journal_reservation_tests.rs",
            "crates/secure-client-session/src/core_contact_outcome.rs",
            "crates/secure-client-session/src/core_contact_outcome_tests.rs",
            "crates/secure-client-session/src/core_contact_request.rs",
            "crates/secure-client-session/src/core_contact_request_tests.rs",
            "crates/secure-client-session/src/core_contact_retirement.rs",
            "crates/secure-client-session/src/core_contact_retirement_tests.rs",
        ])

    def test_contact_supervision_has_exact_driver_owner_and_test_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            expected = [
                "crates/secure-endpoint/src/integration_evidence/native_client_contacts.rs",
                "crates/secure-endpoint/src/integration_evidence/native_contact_supervision.rs",
                "crates/secure-endpoint/src/integration_evidence/native_contact_supervision_tests.rs",
                "crates/secure-endpoint/src/integration_evidence/native_profile_contact_supervision_tests.rs",
            ]
            actual = [name for name in listed if "contact_supervision" in name
                      or name.endswith("/native_client_contacts.rs")]
            self.assertEqual(actual, expected)
            for name in expected:
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_current_inventory_lists_exact_native_contact_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([name for name in listed if "/native_profile_contact" in name], [
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_capacity_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_commit.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_commit_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_confirmation_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_journal_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_native_fixture.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_native_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_outcome.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_outcome_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_preflight_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_prompt.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_prompt_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_recovery_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_retirement.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_retirement_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_supervision_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_tests.rs",
        ])

    def test_current_inventory_lists_exact_contact_candidate_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([name for name in listed if "/client_contact" in name], [
            "crates/secure-endpoint/src/integration_evidence/client_contact.rs",
            "crates/secure-endpoint/src/integration_evidence/client_contact_backing.rs",
            "crates/secure-endpoint/src/integration_evidence/client_contact_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_logind/client_contact_fixture_tests.rs",
        ])

    def test_current_inventory_lists_exact_gtk_profile_observation_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if path.startswith(
                "crates/secure-client-gtk-control/src/profile_observation")],
            ["crates/secure-client-gtk-control/src/profile_observation_tests.rs",
             "crates/secure-client-gtk-control/src/profile_observations.rs"],
        )

    def test_current_inventory_lists_exact_selected_profile_open_source(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([name for name in listed if "profile_open" in name],
                         ["crates/secure-repository-linux/src/profile_open.rs"])

    def test_current_inventory_lists_exact_selected_lifecycle_restore_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([name for name in listed if "selected_unlock" in name],
                         ["crates/secure-endpoint/src/integration_evidence/native_selected_unlock.rs",
                          "crates/secure-endpoint/tests/native_custody/selected_unlock.rs"])

    def test_current_inventory_lists_exact_trusted_desktop_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if path.startswith((
                "crates/secure-client-gtk-control/src/trusted_desktop",
                "crates/secure-client-session/src/trusted_desktop",
            ))],
            ["crates/secure-client-gtk-control/src/trusted_desktop.rs",
             "crates/secure-client-session/src/trusted_desktop.rs",
             "crates/secure-client-session/src/trusted_desktop_tests.rs"],
        )

    def test_current_inventory_lists_exact_renderer_startup_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if ("renderer_startup" in path and path.startswith((
                "crates/secure-client-contract/", "crates/secure-client-session/")))
             or path == "docs/SECURE_CLIENT_RENDERER_STARTUP_V1.md"],
            ["crates/secure-client-contract/src/renderer_startup.rs",
             "crates/secure-client-contract/tests/renderer_startup.rs",
             "crates/secure-client-session/src/renderer_startup.rs",
             "crates/secure-client-session/src/renderer_startup_tests.rs",
             "docs/SECURE_CLIENT_RENDERER_STARTUP_V1.md"],
        )

    def test_current_inventory_lists_exact_renderer_adapter_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = [
            "crates/secure-client-session/src/attachment_renderer.rs",
            "crates/secure-client-session/src/gui_renderer.rs",
            "crates/secure-client-session/tests/renderer_attachment.rs",
            "crates/secure-client-session/tests/support/renderer-peer.rs",
        ]
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if any(
            name in path for name in ("attachment_renderer", "gui_renderer", "renderer_attachment", "renderer-peer")
        )], expected)

    def test_current_inventory_lists_exact_dedicated_gtk_client_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if any(name in path for name in (
            "encrypted-profile-client", "gtk_client_tests", "gtk_client_harness",
        ))], [
            "crates/secure-client-gtk-control/src/bin/encrypted-profile-client.rs",
            "crates/secure-endpoint/src/integration_evidence/native_logind/gtk_client_tests.rs",
            "scripts/run_gtk_client_tests.py",
            "scripts/test_gtk_client_harness.py",
        ])

    def test_current_inventory_lists_exact_native_profile_launcher_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if path in NATIVE_PROFILE_LAUNCHER_SOURCES],
            list(NATIVE_PROFILE_LAUNCHER_SOURCES),
        )

    def test_current_inventory_lists_exact_native_profile_launcher_fixture_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if path.startswith("scripts/")
             and "native_profile_launcher" in path],
            ["scripts/native_profile_launcher_fixture.py",
             "scripts/native_profile_launcher_namespace.py",
             "scripts/run_native_profile_launcher_tests.py",
             "scripts/test_native_profile_launcher_harness.py"],
        )

    def test_normal_parent_ceremony_adds_only_source_helpers(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "native_parent_profile_fixture" in path
                          or "native_profile_authentication_fixture" in path], [
            "crates/secure-endpoint/tests/native_parent_profile_fixture.rs",
            "scripts/native_profile_authentication_fixture.py",
        ])
        self.assertFalse(any("screenshooter" in path or "captures/" in path or "profile-fixture" in path
                             for path in listed))

    def test_message_page_inventory_has_exact_projection_and_test_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "message_page" in path], [
            "crates/secure-endpoint/src/integration_evidence/message_page.rs",
            "crates/secure-endpoint/src/integration_evidence/message_page_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_message_page_tests.rs",
        ])

    def test_client_conversation_inventory_contains_only_five_exact_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "client_conversation" in path], [
            "crates/secure-endpoint/src/integration_evidence/client_conversation.rs",
            "crates/secure-endpoint/src/integration_evidence/client_conversation_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/client_conversation_view.rs",
            "crates/secure-endpoint/src/integration_evidence/client_conversation_view_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_client_conversation_tests.rs",
        ])

    def test_client_message_view_inventory_contains_two_exact_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "client_message_view" in path], [
            "crates/secure-endpoint/src/integration_evidence/client_message_view.rs",
            "crates/secure-endpoint/src/integration_evidence/client_message_view_tests.rs",
        ])

    def test_close_probe_is_exact_source_only_admission(self):
        source = "testing/native_profile_close/probe.c"
        self.assertTrue(packet._relative(source))
        for refused in ("testing/native_profile_close/close-module.so",
                        "testing/native_profile_close/other.c", "testing/native_profile_close/probe.c/extra",
                        "testing/native_profile_close/../probe.c"):
            self.assertFalse(packet._relative(refused))
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            packet._read_file(root_fd, source)
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if path.startswith("testing/native_profile_close/")], [source])

    def test_keyboard_probe_is_exact_source_only_admission(self):
        source = "testing/native_profile_input/probe.c"
        self.assertTrue(packet._relative(source))
        for refused in ("testing/native_profile_input/input-module.so",
                        "testing/native_profile_input/other.c", "testing/native_profile_input/probe.c/extra",
                        "testing/native_profile_input/../probe.c"):
            self.assertFalse(packet._relative(refused))
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            packet._read_file(root_fd, source)
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), packet.MAX_FILES)
        self.assertEqual([path for path in listed if path.startswith("testing/native_profile_input/")], [source])

    def test_current_inventory_lists_exact_owned_profile_creation_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if path.startswith(
                "crates/secure-repository-linux/src/profile_creation")],
            ["crates/secure-repository-linux/src/profile_creation.rs",
             "crates/secure-repository-linux/src/profile_creation_native_tests.rs",
             "crates/secure-repository-linux/src/profile_creation_tests.rs"],
        )

    def test_current_inventory_lists_exact_owned_profile_initialization_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if "profile_initialization" in path],
            ["crates/secure-endpoint/src/integration_evidence/native_profile_initialization.rs",
             "crates/secure-endpoint/tests/native_custody/profile_initialization.rs",
             "crates/secure-repository-linux/src/profile_initialization.rs",
             "crates/secure-repository-linux/src/profile_initialization_tests.rs"],
        )

    def test_current_inventory_lists_exact_owned_configuration_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if "native_profile_configuration" in path],
            ["crates/secure-endpoint/src/integration_evidence/native_profile_configuration.rs",
             "crates/secure-endpoint/src/integration_evidence/native_profile_configuration/creation.rs",
         "crates/secure-endpoint/src/integration_evidence/native_profile_configuration/creation_dispatch.rs",
         "crates/secure-endpoint/src/integration_evidence/native_profile_configuration/creation_tests.rs",
         "crates/secure-endpoint/src/integration_evidence/native_profile_configuration/files.rs",
             "crates/secure-endpoint/src/integration_evidence/native_profile_configuration/format.rs",
             "crates/secure-endpoint/src/integration_evidence/native_profile_configuration/tests.rs"],
        )

    def test_current_inventory_lists_exact_retained_pam_policy_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if "native_pam_policy" in path],
            ["crates/secure-endpoint/src/integration_evidence/native_pam_policy.rs",
             "crates/secure-endpoint/src/integration_evidence/native_pam_policy/files.rs",
             "crates/secure-endpoint/src/integration_evidence/native_pam_policy/layout.rs",
         "crates/secure-endpoint/src/integration_evidence/native_pam_policy/tests.rs"],
        )

    def test_current_inventory_lists_exact_pam_transaction_and_synthetic_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            "crates/secure-endpoint/src/integration_evidence/native_pam.rs",
            "crates/secure-endpoint/src/integration_evidence/native_pam/conversation.rs",
            "crates/secure-endpoint/src/integration_evidence/native_pam/process.rs",
            "crates/secure-endpoint/src/integration_evidence/native_pam/tests.rs",
            "crates/secure-endpoint/tests/native_pam_process.rs",
            "scripts/run_native_pam_tests.py", "scripts/test_native_pam_harness.py",
            "testing/native_pam_transaction/module.c",
        }
        self.assertEqual(len(listed), 1410)
        self.assertEqual({path for path in listed if "native_pam" in path and "native_pam_policy" not in path}, expected)
        for denied in ["testing/native_pam_transaction/module.so", "testing/native_pam_transaction/pam_unix.so",
                       "testing/native_pam_transaction/other.c", "testing/native_pam_transaction/policy",
                       "testing/native_pam_transaction/nested/module.c"]:
            self.assertFalse(packet._relative(denied))

    def test_current_inventory_lists_exact_authentication_transport_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual({path for path in listed if "secure-client-channel/" in path and "authentication" in path}, {
            "crates/secure-client-channel/src/authentication.rs",
            "crates/secure-client-channel/src/authentication_tests.rs",
            "crates/secure-client-channel/src/linux_authentication.rs",
            "crates/secure-client-channel/src/linux_authentication_tests.rs",
            "crates/secure-client-channel/tests/authentication_process.rs",
        })

    def test_current_inventory_lists_exact_contact_confirmation_transport_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual({path for path in listed if "secure-client-channel/" in path and "contact_confirmation" in path}, {
            "crates/secure-client-channel/src/contact_confirmation.rs",
            "crates/secure-client-channel/src/contact_confirmation_tests.rs",
            "crates/secure-client-channel/src/linux_contact_confirmation.rs",
            "crates/secure-client-channel/src/linux_contact_confirmation_tests.rs",
        })

    def test_current_inventory_lists_exact_supervised_authentication_join(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            "crates/secure-endpoint/src/bin/native-authentication-worker.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempts.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_peer.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_peer_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_channel.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_channel_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_client.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_client_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_common.rs",
            "crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_protocol.rs",
            *["crates/secure-endpoint/src/integration_evidence/native_authentication/" + name + ".rs"
              for name in ("bootstrap", "broker", "clock", "process", "worker", "tests", "prompt", "prompt/entry", "prompt/parent", "prompt/tests", "prompt/creation",
                           "ceremony_host", "ceremony_host/protocol", "ceremony_host/parent",
                           "ceremony_host/entry", "ceremony_host/tests", "prompt/host_peer_fixture",
                           "abandonment", "abandonment_tests", "prompt/abandonment_peer_fixture")],
            "crates/secure-endpoint/tests/native_authentication_process.rs",
            "scripts/run_native_authentication_tests.py", "scripts/test_native_authentication_harness.py",
        }
        self.assertEqual(len(listed), 1410)
        self.assertEqual({path for path in listed if "native_authentication" in path or "native-authentication" in path}, expected)
        self.assertFalse(packet._relative("testing/native_authentication/worker"))

    def test_gtk_authentication_prompt_sources_are_exact_and_bounded(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        expected = {
            "crates/secure-client-gtk-control/src/bin/authentication-prompt.rs",
            "crates/secure-client-gtk-control/src/authentication_prompt.rs",
            "crates/secure-client-gtk-control/src/authentication_prompt/secret.rs",
            "crates/secure-client-gtk-control/src/authentication_prompt/abandonment.rs",
            "crates/secure-client-gtk-control/tests/support/gtk-authentication-prompt.rs",
            "scripts/run_gtk_authentication_tests.py",
            "scripts/test_gtk_authentication_harness.py",
        }
        observed = {path for path in listed if "authentication_prompt" in path
                    or "gtk-authentication" in path or "gtk_authentication" in path
                    or path == "crates/secure-client-gtk-control/src/bin/authentication-prompt.rs"}
        self.assertEqual(observed, expected)
        self.assertEqual(len(listed), 1410)
        self.assertFalse(packet._relative("testing/gtk_authentication/credential"))

    def test_current_inventory_lists_exact_core_unlock_intent_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if "core_unlock_intent" in path],
            ["crates/secure-client-session/src/core_unlock_intent.rs",
             "crates/secure-client-session/src/core_unlock_intent_tests.rs"],
        )
        self.assertEqual(
            [path for path in listed if "core_catalogue_request" in path],
            ["crates/secure-client-session/src/core_catalogue_request.rs",
             "crates/secure-client-session/src/core_catalogue_request_tests.rs"],
        )
        self.assertEqual(
            [path for path in listed if "client_conversation_view" in path],
            ["crates/secure-endpoint/src/integration_evidence/client_conversation_view.rs",
             "crates/secure-endpoint/src/integration_evidence/client_conversation_view_tests.rs"],
        )
        self.assertEqual(
            [path for path in listed if "core_catalogue_reservation" in path
             or "client_catalogue_resources" in path],
            ["crates/secure-client-session/src/core_catalogue_reservation.rs",
             "crates/secure-client-session/src/core_catalogue_reservation_tests.rs",
             "crates/secure-endpoint/src/integration_evidence/client_catalogue_resources.rs"],
        )

    def test_current_inventory_lists_exact_five_invitation_route_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual({path for path in listed if any(fragment in path for fragment in (
            '/core_contact_invitation', '/native_client_invitation', '/native_profile_invitation',
        ))}, set(INVITATION_ROUTE_SOURCES))
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_request_bound_native_catalogue_has_exact_two_new_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual(
            [path for path in listed if "native_profile_catalogue" in path],
            ["crates/secure-endpoint/src/integration_evidence/native_profile_catalogue.rs",
             "crates/secure-endpoint/src/integration_evidence/native_profile_catalogue_tests.rs"],
        )
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_native_message_owner_has_exact_three_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "native_profile_message" in path], [
            "crates/secure-endpoint/src/integration_evidence/native_profile_message_continuation_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_message_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_messages.rs",
        ])
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_message_reservation_has_exact_two_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "core_message_reservation" in path], [
            "crates/secure-client-session/src/core_message_reservation.rs",
            "crates/secure-client-session/src/core_message_reservation_tests.rs",
        ])
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_message_delivery_has_exact_two_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "core_message_delivery" in path], [
            "crates/secure-client-session/src/core_message_delivery.rs",
            "crates/secure-client-session/src/core_message_delivery_tests.rs",
        ])
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_message_continuation_has_exact_two_test_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "message_continuation_tests.rs" in path], [
            "crates/secure-client-session/src/core_message_continuation_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_message_continuation_tests.rs",
        ])
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_content_dispatch_has_exact_three_new_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "core_content_dispatch" in path or "native_client_content" in path], [
            "crates/secure-client-session/src/core_content_dispatch_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_client_content.rs",
            "crates/secure-endpoint/src/integration_evidence/native_client_content_tests.rs",
        ])

    def test_gtk_content_has_exact_backing_reader_and_test_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if path.endswith((
            "gui_content_backing.rs", "profile_content.rs", "profile_content_tests.rs"))], [
            "crates/secure-client-gtk-control/src/profile_content.rs",
            "crates/secure-client-gtk-control/src/profile_content_tests.rs",
            "crates/secure-client-session/src/gui_content_backing.rs",
        ])

    def test_native_content_acceptance_has_exact_two_fixture_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if path.endswith((
            "fixtures/client-content-peer.rs", "client_content_fixture_tests.rs"))], [
            "crates/secure-endpoint/src/bin/fixtures/client-content-peer.rs",
            "crates/secure-endpoint/src/integration_evidence/native_logind/client_content_fixture_tests.rs",
        ])

    def test_abandonment_retirement_has_exact_four_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if "abandonment_retirement" in path], [
            "crates/secure-client-session/src/core_contact_abandonment_retirement.rs",
            "crates/secure-client-session/src/core_contact_abandonment_retirement_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_retirement.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_retirement_tests.rs",
        ])
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_abandonment_commit_has_exact_two_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if "abandonment_commit" in path], [
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_commit.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_commit_tests.rs",
        ])
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_abandonment_outcome_has_exact_six_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if "abandonment_outcome" in path
                          or "abandonment-outcome" in path], [
            "crates/secure-client-session/src/core_contact_abandonment_outcome.rs",
            "crates/secure-client-session/src/core_contact_abandonment_outcome_tests.rs",
            "crates/secure-endpoint/src/bin/client-abandonment-outcome-peer-fixture.rs",
            "crates/secure-endpoint/src/bin/fixtures/client-abandonment-outcome-peer.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_outcome.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_outcome_tests.rs",
        ])
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_abandonment_custody_has_exact_three_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if "abandonment_custody" in path], [
            "crates/secure-endpoint/src/integration_evidence/native_abandonment_custody_counter_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_abandonment_custody_tests.rs",
            "scripts/native_abandonment_custody_fixture.py",
        ])
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_contact_recovery_contract_has_exact_two_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if path.endswith((
            "/contact_operation_views.rs", "/contact_recovery_codec.rs"))], [
            "crates/secure-client-contract/src/contact_operation_views.rs",
            "crates/secure-client-contract/tests/contact_recovery_codec.rs",
        ])
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_contact_journal_recovery_has_exact_four_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if path.endswith((
            "/contact_confirmation_recovery.rs", "/contact_confirmation_recovery_tests.rs",
            "/native_contact_recovery.rs", "/native_profile_contact_recovery_tests.rs"))], [
            "crates/secure-endpoint/src/integration_evidence/contact_confirmation_recovery.rs",
            "crates/secure-endpoint/src/integration_evidence/contact_confirmation_recovery_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_contact_recovery.rs",
            "crates/secure-endpoint/src/integration_evidence/native_profile_contact_recovery_tests.rs",
        ])
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_native_unlock_context_has_exact_three_new_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)
        self.assertEqual([path for path in listed if "unlock_context" in path or "unlock-context-peer" in path], [
            "crates/secure-endpoint/src/bin/client-unlock-context-peer-fixture.rs",
            "crates/secure-endpoint/src/integration_evidence/native_logind/unlock_context_fixture_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_unlock_context.rs",
        ])

    def test_native_attempt_composition_has_exact_five_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if "native_unlock_attempt" in path
                          or "attempt_composition_fixture" in path
                          or path.endswith("run_native_attempt_composition_tests.py")], [
            "crates/secure-endpoint/src/integration_evidence/native_logind/attempt_composition_fixture_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_unlock_attempt.rs",
            "crates/secure-endpoint/src/integration_evidence/native_unlock_attempt_charged_tests.rs",
            "crates/secure-endpoint/src/integration_evidence/native_unlock_attempt_tests.rs",
            "scripts/run_native_attempt_composition_tests.py",
        ])
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_standalone_attempt_service_has_exact_five_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if "attempt-service" in path or "attempt_service" in path], [
            "crates/secure-endpoint/src/bin/native-attempt-service.rs",
            "crates/secure-endpoint/src/bin/native-attempt-service/runtime.rs",
            "crates/secure-endpoint/src/bin/native-attempt-service/tests.rs",
            "scripts/run_native_attempt_service_tests.py",
            "scripts/test_native_attempt_service_harness.py",
        ])
        self.assertEqual((packet.MAX_FILES, packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_session_account_binding_has_exact_source_inventory_entry(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if path.endswith("native_logind/account.rs")], [
            "crates/secure-endpoint/src/integration_evidence/native_logind/account.rs",
        ])
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))

    def test_retained_native_prompt_has_exact_two_new_source_entries(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        self.assertEqual([path for path in listed if "held-prompt" in path or "native_unlock_prompt" in path], [
            "crates/secure-endpoint/src/bin/authentication-held-prompt-fixture.rs",
            "crates/secure-endpoint/src/integration_evidence/native_unlock_prompt.rs",
        ])
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))

    def test_changed_source_between_full_observations_cannot_publish_manifest(self):
        with self.tree() as (repo, output, _paths):
            original_read = packet._read_file
            observations = 0

            def read(root_fd, relative):
                nonlocal observations
                if relative == EXAMPLE:
                    observations += 1
                    if observations == 2:
                        (repo / relative).write_bytes(b"changed during observation\n")
                return original_read(root_fd, relative)

            with mock.patch.object(packet, "_read_file", side_effect=read):
                self.assert_refused(lambda: packet.create_packet(repo, output))
            self.assertGreaterEqual(observations, 2)
            self.assertFalse(self.manifest_file(output).exists())

    def test_changed_git_observation_cannot_publish_a_mislabelled_snapshot(self):
        for changed in ({"head": "b" * 40, "worktree_dirty": True},
                        {"head": "a" * 40, "worktree_dirty": False}):
            with self.subTest(changed=changed), self.tree() as (repo, output, _paths):
                with mock.patch.object(packet, "_git_state", side_effect=[self.git_state.copy(), changed]):
                    self.assert_refused(lambda: packet.create_packet(repo, output))
                self.assertFalse(output.exists())

    def test_source_or_manifest_write_failure_leaves_no_valid_completion(self):
        for failing in ("source/" + EXAMPLE, "manifest.json"):
            with self.subTest(failing=failing), self.tree() as (repo, output, _paths):
                original_write = packet._write_file

                def write(root_fd, relative, data):
                    if relative == failing:
                        raise OSError("untrusted write detail")
                    return original_write(root_fd, relative, data)

                with mock.patch.object(packet, "_write_file", side_effect=write):
                    self.assert_refused(lambda: packet.create_packet(repo, output))
                self.assertTrue(output.is_dir())
                self.assertEqual(output.stat().st_mode & 0o777, 0o700)
                self.assertFalse(self.manifest_file(output).exists())
                self.assert_refused(lambda: self.verify_without_git(output))

    def test_missing_or_changed_packet_source_is_refused(self):
        for mutation in ("missing", "changed"):
            with self.subTest(mutation=mutation), self.tree() as (repo, output, _paths):
                packet.create_packet(repo, output)
                source = self.source_file(output, EXAMPLE)
                if mutation == "missing":
                    source.unlink()
                else:
                    source.write_bytes(b"tampered copied source\n")
                self.assert_refused(lambda: self.verify_without_git(output))

    def test_extra_file_directory_and_symlink_are_refused(self):
        for relative, shape in (("extra", "file"), ("source/docs/extra", "file"),
                                ("source/docs/empty", "directory"), ("extra", "symlink")):
            with self.subTest(relative=relative, shape=shape), self.tree() as (repo, output, _paths):
                packet.create_packet(repo, output)
                extra = output / relative
                if shape == "file":
                    extra.write_bytes(b"unlisted")
                elif shape == "directory":
                    extra.mkdir(mode=0o700)
                else:
                    extra.symlink_to(output.parent / "missing")
                self.assert_refused(lambda: self.verify_without_git(output))

    def test_packet_manifest_source_and_parent_links_are_refused(self):
        for relative, shape in (("manifest.json", "symlink"), ("manifest.json", "hardlink"),
                                ("source/" + EXAMPLE, "symlink"), ("source/" + EXAMPLE, "hardlink"),
                                ("source/crates/example/src", "parent-symlink")):
            with self.subTest(relative=relative, shape=shape), self.tree() as (repo, output, _paths):
                packet.create_packet(repo, output)
                source = output / relative
                target = output.parent / "external-copy"
                if shape == "hardlink":
                    target.hardlink_to(source)
                else:
                    source.rename(target)
                    source.symlink_to(target, target_is_directory=shape == "parent-symlink")
                self.assert_refused(lambda: self.verify_without_git(output))

    def test_missing_invalid_duplicate_key_or_oversized_manifest_is_refused(self):
        for shape in ("missing", "invalid", "duplicate", "oversized"):
            with self.subTest(shape=shape), self.tree() as (repo, output, _paths):
                manifest = packet.create_packet(repo, output)
                path = self.manifest_file(output)
                if shape == "missing":
                    path.unlink()
                elif shape == "invalid":
                    path.write_bytes(b"{")
                elif shape == "duplicate":
                    path.write_bytes(b'{"schema":"other",' + canonical(manifest)[1:])
                else:
                    path.write_bytes(b" " * (FILE_LIMIT + 1))
                self.assert_refused(lambda: self.verify_without_git(output))

    def test_rehashed_manifest_cannot_claim_signoff_or_production_authorization(self):
        for key, value in (("review_status", "approved"), ("review_status", "reviewed"),
                           ("production_authorization", True), ("production_authorization", 0),
                           ("reviewer", "synthetic reviewer")):
            with self.subTest(key=key, value=value), self.tree() as (repo, output, _paths):
                manifest = packet.create_packet(repo, output)
                manifest[key] = value
                self.reseal(output, manifest)
                self.assert_refused(lambda: self.verify_without_git(output))

    def test_rehashed_manifest_requires_exact_shapes_paths_counts_sizes_and_hashes(self):
        for mutation in ("schema", "missing-key", "extra-entry-key", "duplicate", "reverse",
                         "traversal", "absolute", "backslash", "hidden", "size", "negative-size",
                         "bool-size", "hash", "snapshot", "git-extra", "git-head", "git-dirty"):
            with self.subTest(mutation=mutation), self.tree() as (repo, output, _paths):
                manifest = packet.create_packet(repo, output)
                entry = manifest["files"][0]
                if mutation == "schema":
                    manifest["schema"] = "other"
                elif mutation == "missing-key":
                    del manifest["review_status"]
                elif mutation == "extra-entry-key":
                    entry["extra"] = False
                elif mutation == "duplicate":
                    manifest["files"].append(entry.copy())
                elif mutation == "reverse":
                    manifest["files"].reverse()
                elif mutation in ("traversal", "absolute", "backslash", "hidden"):
                    entry["path"] = {"traversal": "../outside", "absolute": "/outside",
                                     "backslash": "docs\\outside", "hidden": "docs/.hidden"}[mutation]
                elif mutation in ("size", "negative-size", "bool-size"):
                    entry["size"] = {"size": FILE_LIMIT + 1, "negative-size": -1, "bool-size": True}[mutation]
                elif mutation == "hash":
                    entry["sha256"] = "0" * 64
                elif mutation == "snapshot":
                    pass
                elif mutation == "git-extra":
                    manifest["git"]["approved"] = True
                elif mutation == "git-head":
                    manifest["git"]["head"] = "g" * 40
                else:
                    manifest["git"]["worktree_dirty"] = "false"
                self.reseal(output, manifest)
                if mutation == "snapshot":
                    manifest["snapshot_sha256"] = "0" * 64
                    self.manifest_file(output).write_bytes(canonical(manifest) + b"\n")
                self.assert_refused(lambda: self.verify_without_git(output))

    def test_rehashed_file_inventory_must_match_copied_source_list(self):
        with self.tree() as (repo, output, _paths):
            manifest = packet.create_packet(repo, output)
            manifest["files"] = [entry for entry in manifest["files"] if entry["path"] != EXAMPLE]
            self.source_file(output, EXAMPLE).unlink()
            self.reseal(output, manifest)
            self.assert_refused(lambda: self.verify_without_git(output))

    def test_different_refusals_use_one_fixed_content_free_diagnostic(self):
        with self.tree() as (repo, output, _paths):
            source = repo / EXAMPLE
            source.unlink()
            missing = self.assert_refused(lambda: packet.create_packet(repo, output))
            source.write_bytes(b"synthetic source only\n")
            manifest = packet.create_packet(repo, output.parent / "valid")
            manifest["production_authorization"] = True
            self.reseal(output.parent / "valid", manifest)
            signoff = self.assert_refused(lambda: packet.verify_packet(output.parent / "valid"))
            self.assertEqual(missing, signoff)

    def test_cli_success_has_only_fixed_labels_digest_and_unreviewed_status(self):
        for command, option, label in (("create", "--output", "CREATED"),
                                       ("verify", "--packet", "VERIFIED")):
            with self.subTest(command=command), \
                 mock.patch.object(packet, "create_packet", return_value={"snapshot_sha256": "b" * 64}) as create, \
                 mock.patch.object(packet, "verify_packet", return_value={"snapshot_sha256": "b" * 64}) as verify, \
                 redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(packet.main([command, option, "/untrusted/private-state"]), 0)
            self.assertEqual(output.getvalue(), f"SECURITY_REVIEW_PACKET_{label}\n"
                             f"SNAPSHOT_SHA256={'b' * 64}\nREVIEW_STATUS=UNREVIEWED\n")
            self.assertEqual(errors.getvalue(), "")
            if command == "create":
                create.assert_called_once_with(Path(packet.__file__).resolve().parent.parent,
                                               Path("/untrusted/private-state"))
                verify.assert_not_called()
            else:
                verify.assert_called_once_with(Path("/untrusted/private-state"),
                                               expected_commit=None, expected_snapshot=None)
                create.assert_not_called()

    def test_pinned_cli_requires_matching_values_and_a_clean_snapshot(self):
        self.git_state["worktree_dirty"] = False
        with self.tree() as (repo, output, _):
            manifest = packet.create_packet(repo, output)
            commit = manifest["git"]["head"]
            digest = manifest["snapshot_sha256"]
            command = ["verify", "--packet", str(output)]
            commit_pin = ["--expected-commit", commit]
            digest_pin = ["--expected-snapshot", digest]

            with redirect_stdout(io.StringIO()) as result:
                self.assertEqual(packet.main(command + commit_pin + digest_pin), 0)
            self.assertIn("SECURITY_REVIEW_PACKET_VERIFIED\n", result.getvalue())
            for pins in (commit_pin, digest_pin,
                         ["--expected-commit", "b" * 40] + digest_pin,
                         commit_pin + ["--expected-snapshot", "0" * 64]):
                with self.subTest(pins=pins), redirect_stdout(io.StringIO()) as result:
                    self.assertEqual(packet.main(command + pins), 1)
                    self.assertEqual(result.getvalue(), "SECURITY_REVIEW_PACKET_REFUSED\n")

            manifest["git"]["worktree_dirty"] = True
            self.reseal(output, manifest)
            self.assertTrue(packet.verify_packet(output)["git"]["worktree_dirty"])
            with redirect_stdout(io.StringIO()) as result:
                self.assertEqual(packet.main(command + commit_pin +
                                             ["--expected-snapshot", manifest["snapshot_sha256"]]), 1)
                self.assertEqual(result.getvalue(), "SECURITY_REVIEW_PACKET_REFUSED\n")

    def test_cli_argument_and_packet_errors_never_echo_supplied_content(self):
        cases = ([], ["create"], ["verify"], ["untrusted-command"],
                 ["create", "--output", "/untrusted/private-state", "--repo", "/untrusted/repo"],
                 ["verify", "--packet", "/untrusted/private-state", "--approve"],
                 ["create", "--output", "/untrusted/private-state"],
                 ["verify", "--packet", "/untrusted/private-state"])
        for arguments in cases:
            with self.subTest(arguments=arguments), \
                 mock.patch.object(packet, "create_packet", side_effect=packet.PacketError()) as create, \
                 mock.patch.object(packet, "verify_packet", side_effect=packet.PacketError()) as verify, \
                 redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(packet.main(arguments), 1)
            self.assertEqual(output.getvalue(), "SECURITY_REVIEW_PACKET_REFUSED\n")
            self.assertEqual(errors.getvalue(), "")
            if len(arguments) != 3:
                create.assert_not_called()
                verify.assert_not_called()


@unittest.skipIf(tomllib is None, "workspace inventory checks require Python 3.11+ tomllib")
class CheckoutInventoryTests(unittest.TestCase):
    """Check completeness independently of exporter admission."""

    def setUp(self):
        for target in ("subprocess.Popen", "subprocess.run", "socket.socket", "socket.create_connection"):
            patcher = mock.patch(target, side_effect=AssertionError("inventory checks must not execute or connect"))
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ("create_packet", "verify_packet", "_git_state"):
            patcher = mock.patch.object(packet, name, side_effect=AssertionError("inventory checks never export or inspect Git"))
            patcher.start()
            self.addCleanup(patcher.stop)

    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sources = (DESKTOP_INPUTS | set(GTK_RUST_CANDIDATE_SOURCES)
                       | set(NATIVE_PROFILE_LAUNCHER_SOURCES)
                       | {"Cargo.toml", "crates/secure-endpoint/Cargo.toml",
                          "crates/secure-endpoint/src/lib.rs",
                          "crates/secure-endpoint/build.rs"})
            for relative in sources:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic source; must not execute\n")
            (root / "Cargo.toml").write_bytes(
                b'[workspace]\nmembers = ["clients/linux-gtk4-rust-candidate", "crates/secure-endpoint"]\n'
            )
            yield root, sources

    def test_candidate_model_exact_admission_rejects_unlisted_neighbors(self):
        self.assertEqual(packet.CANDIDATE_MODEL_SOURCES, CANDIDATE_MODEL_SOURCES)
        for relative in CANDIDATE_MODEL_SOURCES:
            self.assertTrue(packet._relative(relative), relative)
        for relative in ("clients/linux-candidate-model/src/extra.rs",
                         "clients/linux-candidate-model/build.rs",
                         "clients/linux-candidate-model/state.json",
                         "clients/linux-candidate-model-other/Cargo.toml"):
            self.assertFalse(packet._relative(relative), relative)

    def test_candidate_model_member_requires_every_rust_input(self):
        with self.fixture() as (root, sources):
            for relative in CANDIDATE_MODEL_SOURCES:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic source; must not execute\n")
            manifest = root / "Cargo.toml"
            manifest.write_text(manifest.read_text().replace(
                'members = [', 'members = ["clients/linux-candidate-model", '))
            expected = sources | CANDIDATE_MODEL_SOURCES
            require_checkout_inventory(root, expected)
            for relative in CANDIDATE_MODEL_SOURCES:
                if relative.endswith(".rs") or relative.endswith("Cargo.toml"):
                    with self.subTest(relative=relative), self.assertRaises(AssertionError):
                        require_checkout_inventory(root, expected - {relative})

    def test_current_checkout_explicit_inventory_covers_workspace_and_desktop_inputs(self):
        root = Path(__file__).resolve().parent.parent
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        require_checkout_inventory(root, listed)
        self.assertTrue(DESKTOP_INPUTS <= set(listed))
        # Completeness checking must not broaden reviewed UI/testing admissions.
        self.assertEqual({name for name in listed if name.startswith("testing/")},
                         set(HPKE_SOURCES) | {OLM_SOURCE} | set(WAYLAND_SOURCES) |
                         set(GTK_DISPLAY_SOURCES) | set(GTK_INHERITED_SOURCES) |
                         set(GTK_OWNED_SOURCES) | {"testing/pickle_cleanup/Cargo.toml",
                                                  "testing/pickle_cleanup/Cargo.lock",
                                                  "testing/pickle_cleanup/README.md",
                                                  "testing/pickle_cleanup/src/main.rs",
                                                  "testing/pickle_cleanup/probe.c",
                                                  "testing/pidfd_ancillary/Cargo.toml",
                                                  "testing/pidfd_ancillary/Cargo.lock",
                                                  "testing/pidfd_ancillary/README.md",
                                                  "testing/pidfd_ancillary/src/main.rs",
                                                  "testing/native_profile_close/probe.c",
                                                  "testing/native_profile_input/probe.c",
                                                  "testing/native_pam_transaction/module.c"})
        self.assertFalse(any(name.startswith(("clients/", "testing/gui_api/"))
                           and name not in GTK_RUST_CANDIDATE_SOURCES | CANDIDATE_MODEL_SOURCES for name in listed))
        for relative in ("clients/linux-gtk4-spike/wobbegong_linux_spike/application.py",
                         "testing/gui_api/run.py", "testing/gui_api/gtk.py",
                         "testing/crypto_interop/unreviewed.py"):
            self.assertFalse(packet._relative(relative))
        self.assertEqual(packet.REQUIRED_FILES, frozenset(REQUIRED))

    def test_checkout_detects_each_omitted_invitation_route_source(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = set(packet._source_files(packet._read_file(root_fd, SOURCE_LIST)))
        finally:
            os.close(root_fd)
        require_checkout_inventory(root, listed)
        for missing in sorted(INVITATION_ROUTE_SOURCES):
            with self.subTest(missing=missing), self.assertRaises(AssertionError) as error:
                require_checkout_inventory(root, listed - {missing})
            self.assertEqual(str(error.exception),
                             'checkout build inputs absent from explicit inventory: ' + missing)

    def test_synthetic_complete_inventory_passes_but_each_omitted_desktop_input_fails(self):
        with self.fixture() as (root, sources):
            self.assertEqual(checkout_build_inputs(root), sources)
            require_checkout_inventory(root, sources)
            for missing in DESKTOP_INPUTS:
                with self.subTest(missing=missing), self.assertRaises(AssertionError) as error:
                    require_checkout_inventory(root, sources - {missing})
                self.assertIn(missing, str(error.exception))
            self.assertEqual(checkout_build_inputs(root), sources)

    def test_candidate_paths_are_exact_and_fixed_inputs_are_not_auto_admitted(self):
        for path in GTK_RUST_CANDIDATE_SOURCES:
            self.assertTrue(packet._relative(path), path)
        for path in (
            "clients/linux-other/Cargo.toml",
            "clients/linux-gtk4-rust-candidate/src/extra.rs",
            "clients/linux-gtk4-rust-candidate/../other.rs",
            "clients/*/Cargo.toml",
        ):
            self.assertFalse(packet._relative(path), path)
        with self.fixture() as (root, sources):
            for missing in GTK_RUST_CANDIDATE_SOURCES:
                with self.subTest(missing=missing), self.assertRaises(AssertionError) as error:
                    require_checkout_inventory(root, sources - {missing})
                self.assertIn(missing, str(error.exception))
            extra = "clients/linux-gtk4-rust-candidate/src/extra.rs"
            path = root / extra
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"compile_error!(\"not an admitted source\");\n")
            with self.assertRaises(AssertionError) as error:
                require_checkout_inventory(root, sources)
            self.assertIn(extra, str(error.exception))

    def test_unlisted_new_rust_source_build_script_and_manifest_are_detected_not_admitted(self):
        with self.fixture() as (root, sources):
            for missing in ("crates/secure-endpoint/src/lib.rs", "crates/secure-endpoint/build.rs",
                            "crates/secure-endpoint/Cargo.toml", "Cargo.toml"):
                with self.subTest(missing=missing), self.assertRaises(AssertionError):
                    require_checkout_inventory(root, sources - {missing})
            added = "crates/secure-endpoint/tests/new_case.rs"
            (root / added).parent.mkdir()
            (root / added).write_bytes(b"compile_error!(\"not executable evidence\");\n")
            with self.assertRaises(AssertionError) as error:
                require_checkout_inventory(root, sources)
            self.assertIn(added, str(error.exception))
            self.assertNotIn(added, sources)

    def test_candidate_new_build_inputs_are_detected_without_path_admission(self):
        for relative in ("clients/linux-gtk4-rust-candidate/build.rs",
                         "clients/linux-gtk4-rust-candidate/nested/Cargo.toml",
                         "clients/linux-gtk4-rust-candidate/tests/new_case.rs"):
            with self.subTest(relative=relative), self.fixture() as (root, sources):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic unlisted source; must not execute\n")
                with self.assertRaises(AssertionError) as error:
                    require_checkout_inventory(root, sources)
                self.assertIn(relative, str(error.exception))
                self.assertFalse(packet._relative(relative))

    def test_candidate_fixed_nonrust_inputs_must_exist_as_regular_files(self):
        for relative in ("clients/linux-gtk4-rust-candidate/README.md",
                         "clients/linux-desktop-spike-fixture/fixture.v3.json",
                         "scripts/run_gtk_rust_candidate_tests.py",
                         "scripts/test_gtk_rust_candidate_harness.py"):
            for kind in ("missing", "symlink"):
                with self.subTest(relative=relative, kind=kind), self.fixture() as (root, sources):
                    path = root / relative
                    path.unlink()
                    if kind == "symlink":
                        path.symlink_to(root / "Cargo.toml")
                    with self.assertRaises((AssertionError, OSError, packet.PacketError)):
                        require_checkout_inventory(root, sources)

    def test_no_symlink_member_directory_or_source_is_traversed(self):
        for kind in ("member", "directory", "source"):
            with self.subTest(kind=kind), self.fixture() as (root, _sources):
                outside = root / "not-a-workspace-input"
                outside.mkdir()
                if kind == "member":
                    (root / "crates/linked").symlink_to(outside, target_is_directory=True)
                    (root / "Cargo.toml").write_bytes(b'[workspace]\nmembers = ["crates/linked"]\n')
                elif kind == "directory":
                    (root / "crates/secure-endpoint/linked").symlink_to(outside, target_is_directory=True)
                else:
                    (root / "crates/secure-endpoint/linked.rs").symlink_to(outside / "absent.rs")
                with self.assertRaises((AssertionError, OSError)):
                    checkout_build_inputs(root)

    def test_workspace_member_shapes_and_discovery_bound_refuse(self):
        with self.fixture() as (root, _sources):
            original = (root / "Cargo.toml").read_bytes()
            for members in ([], ["../outside"], ["/absolute"], ["crates/*"],
                            ["crates/../outside"], ["clients/example"],
                            ["crates/secure-endpoint", "crates/secure-endpoint"]):
                with self.subTest(members=members):
                    (root / "Cargo.toml").write_text("[workspace]\nmembers = " + json.dumps(members) + "\n")
                    with self.assertRaises(AssertionError):
                        checkout_build_inputs(root)
            (root / "Cargo.toml").write_bytes(original)
            with mock.patch(__name__ + ".MAX_INVENTORY_ENTRIES", 1), self.assertRaises(AssertionError):
                checkout_build_inputs(root)


class GitBoundaryTests(unittest.TestCase):
    def setUp(self):
        for target in ("subprocess.Popen", "subprocess.run", "socket.socket", "socket.create_connection",
                       "os.kill", "os.killpg", "selectors.DefaultSelector"):
            patcher = mock.patch(target, side_effect=AssertionError("Git boundary tests require mocked process and I/O"))
            patcher.start()
            self.addCleanup(patcher.stop)

    @contextmanager
    def capture(self, chunks=(b"bounded Git output\n", b"")):
        case = SimpleNamespace(repo=Path("/synthetic-repo"), process=mock.Mock(pid=1234),
                               selector=mock.MagicMock(), events=[], poll_value=None,
                               wait_values=[0, 0])
        case.process.stdout.fileno.return_value = 71
        case.process.poll.side_effect = lambda: case.poll_value
        case.process.kill.side_effect = lambda: case.events.append("kill")
        case.process.stdout.close.side_effect = lambda: case.events.append("close")
        case.selector.__enter__.return_value = case.selector
        case.selector.select.return_value = [object()]
        values = iter(chunks)

        def read(fd, maximum):
            self.assertEqual(fd, 71)
            value = next(values)
            if isinstance(value, BaseException):
                raise value
            self.assertLessEqual(len(value), maximum, "mock must obey the kernel read-size bound")
            return value

        def wait(*, timeout):
            case.events.append(("wait", timeout))
            value = case.wait_values.pop(0)
            if isinstance(value, BaseException):
                raise value
            case.poll_value = value
            return value

        case.process.wait.side_effect = wait
        with ExitStack() as stack:
            case.popen = stack.enter_context(mock.patch.object(subprocess, "Popen", return_value=case.process))
            case.factory = stack.enter_context(mock.patch.object(packet.selectors, "DefaultSelector", return_value=case.selector))
            case.read = stack.enter_context(mock.patch.object(os, "read", side_effect=read))
            case.clock = stack.enter_context(mock.patch.object(packet.time, "monotonic", return_value=100.0))
            yield case

    def test_git_output_uses_fixed_process_environment_and_closes_reaped_pipe(self):
        with self.capture() as case, mock.patch.dict(os.environ, {
            "PATH": "/untrusted", "GIT_CONFIG_GLOBAL": "/untrusted/config",
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "filter.bad.process",
            "GIT_CONFIG_VALUE_0": "untrusted command", "GIT_SSH_COMMAND": "untrusted command",
        }, clear=True):
            arguments = ["status", "--porcelain=v1", "--untracked-files=normal"]
            overrides = ["-c", "filter.safe.clean="]
            self.assertEqual(packet._git_output(case.repo, arguments, overrides=overrides), b"bounded Git output\n")
            case.popen.assert_called_once_with([
                "git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
                "-c", "core.hooksPath=/dev/null", *overrides, *arguments,
            ], cwd=case.repo, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                     "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0"})
            case.selector.register.assert_called_once_with(case.process.stdout, packet.selectors.EVENT_READ)
            self.assertEqual(case.selector.select.call_args_list, [mock.call(10.0), mock.call(10.0)])
            case.selector.__exit__.assert_called_once()
            case.process.kill.assert_not_called()
            self.assertEqual(case.events, [("wait", 10.0), ("wait", 5), "close"])

    def test_git_output_accepts_only_the_selected_exit_codes(self):
        for code, allowed, accepted in ((0, (0,), True), (1, (0, 1), True),
                                        (1, (0,), False), (2, (0, 1), False), (-9, (0,), False)):
            with self.subTest(code=code, allowed=allowed), self.capture(chunks=(b"",)) as case:
                case.wait_values = [code, code]
                if accepted:
                    self.assertEqual(packet._git_output(case.repo, ["config"], allowed_exits=allowed), b"")
                else:
                    with self.assertRaises(packet.PacketError):
                        packet._git_output(case.repo, ["config"], allowed_exits=allowed)
                case.process.kill.assert_not_called()
                case.process.stdout.close.assert_called_once_with()
                self.assertEqual(case.process.wait.call_args_list, [mock.call(timeout=10.0), mock.call(timeout=5)])

    def test_git_output_accepts_exact_capture_limit_and_kills_on_one_extra_byte(self):
        self.assertEqual(packet.MAX_MANIFEST_BYTES, 256 * 1024)
        for overflow in (False, True):
            chunks = (b"x" * 65536,) * 4 + ((b"!",) if overflow else (b"",))
            with self.subTest(overflow=overflow), self.capture(chunks=chunks) as case:
                if overflow:
                    with self.assertRaises(packet.PacketError):
                        packet._git_output(case.repo, ["status"])
                    case.process.kill.assert_called_once_with()
                    self.assertEqual(case.events, ["kill", ("wait", 5), "close"])
                else:
                    self.assertEqual(packet._git_output(case.repo, ["status"]), b"x" * (256 * 1024))
                    case.process.kill.assert_not_called()
                self.assertEqual(case.read.call_args_list,
                                 [mock.call(71, 65536)] * 4 + [mock.call(71, 1)])
                case.process.stdout.close.assert_called_once_with()

    def test_git_output_timeout_kills_only_owned_child_and_closes_selector_and_pipe(self):
        for kind in ("deadline", "selector", "exit-wait"):
            with self.subTest(kind=kind), self.capture(chunks=(b"",)) as case:
                if kind == "deadline":
                    case.clock.side_effect = [100.0, 110.0]
                elif kind == "selector":
                    case.selector.select.return_value = []
                else:
                    case.wait_values = [subprocess.TimeoutExpired("git", 10), 0]
                with self.assertRaises((packet.PacketError, subprocess.TimeoutExpired)):
                    packet._git_output(case.repo, ["status"])
                case.process.kill.assert_called_once_with()
                case.process.stdout.close.assert_called_once_with()
                case.selector.__exit__.assert_called_once()
                self.assertEqual(case.events[-3:], ["kill", ("wait", 5), "close"])
                if kind == "deadline":
                    case.selector.select.assert_not_called()
                if kind != "exit-wait":
                    case.read.assert_not_called()

    def test_git_output_setup_or_read_error_still_kills_waits_and_closes(self):
        for kind in ("selector-create", "register", "select", "read"):
            with self.subTest(kind=kind), self.capture(chunks=(OSError("untrusted read detail"),)) as case:
                if kind == "selector-create":
                    case.factory.side_effect = OSError("selector unavailable")
                elif kind == "register":
                    case.selector.register.side_effect = OSError("register unavailable")
                elif kind == "select":
                    case.selector.select.side_effect = OSError("selector failed")
                with self.assertRaises(OSError):
                    packet._git_output(case.repo, ["status"])
                self.assertEqual(case.events, ["kill", ("wait", 5), "close"])
                case.process.kill.assert_called_once_with()
                case.process.wait.assert_called_once_with(timeout=5)
                case.process.stdout.close.assert_called_once_with()

    def test_git_output_pipe_closure_is_attempted_even_if_child_cleanup_errors(self):
        for kind in ("kill", "wait"):
            with self.subTest(kind=kind), self.capture() as case:
                case.selector.select.return_value = []
                if kind == "kill":
                    case.process.kill.side_effect = OSError("untrusted kill detail")
                else:
                    case.wait_values = [subprocess.TimeoutExpired("owned git", 5)]
                with self.assertRaises((OSError, subprocess.TimeoutExpired)):
                    packet._git_output(case.repo, ["status"])
                case.process.kill.assert_called_once_with()
                case.process.stdout.close.assert_called_once_with()
                case.selector.__exit__.assert_called_once()

    def test_git_output_failed_spawn_does_not_attempt_unknown_child_cleanup(self):
        with mock.patch.object(subprocess, "Popen", side_effect=OSError("synthetic spawn refusal")) as popen, \
             mock.patch.object(packet.selectors, "DefaultSelector") as selector, \
             mock.patch.object(os, "read") as read:
            with self.assertRaises(OSError):
                packet._git_output(Path("/synthetic-repo"), ["status"])
        popen.assert_called_once()
        selector.assert_not_called()
        read.assert_not_called()

    def test_git_state_disables_each_configured_filter_command_and_required_flag(self):
        repo = Path("/synthetic-repo")
        names = ("filter.safe.clean", "filter.safe.process", "filter.safe.smudge", "filter.safe.required",
                 "filter.nested.name-with_dash.clean", "filter.nested.name-with_dash.required")
        expected_overrides = [part for name in names for part in (
            "-c", name + ("=false" if name.endswith(".required") else "="))]
        with mock.patch.object(packet, "_git_output", side_effect=[
            ("\0".join(names) + "\0").encode("ascii"), b"a" * 40 + b"\n", b" M synthetic-file\n",
        ]) as capture, redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(packet._git_state(repo), {"head": "a" * 40, "worktree_dirty": True})
        self.assertEqual(capture.call_args_list, [
            mock.call(repo, ["config", "--null", "--name-only", "--get-regexp",
                            r"^filter\..*\.(clean|process|smudge|required)$"], allowed_exits=(0, 1)),
            mock.call(repo, ["rev-parse", "--verify", "HEAD"], overrides=expected_overrides),
            mock.call(repo, ["status", "--porcelain=v1", "--untracked-files=normal"], overrides=expected_overrides),
        ])
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(errors.getvalue(), "")

    def test_git_state_empty_filter_enumeration_and_clean_status_are_valid(self):
        for head_size in (40, 64):
            with self.subTest(head_size=head_size), mock.patch.object(packet, "_git_output", side_effect=[
                b"", b"b" * head_size + b"\n", b"",
            ]) as capture:
                self.assertEqual(packet._git_state(Path("/synthetic-repo")),
                                 {"head": "b" * head_size, "worktree_dirty": False})
            self.assertEqual(capture.call_count, 3)
            self.assertEqual(capture.call_args_list[1].kwargs, {"overrides": []})
            self.assertEqual(capture.call_args_list[2].kwargs, {"overrides": []})

    def test_git_state_rejects_malformed_nonascii_and_excess_filter_names_before_status(self):
        bad = (b"filter.safe.clean", b"\xff\0", b"filter..clean\0", b"filter.safe.unknown\0",
               b"filter.safe.clean=untrusted-command\0", b"filter.unsafe name.process\0",
               b"filter.safe.clean\nfilter.other.process\0", b"\0", b"filter.safe.clean\0\0",
               b"\0filter.safe.clean\0",
               b"".join(f"filter.f{index}.clean\0".encode("ascii") for index in range(129)))
        for content in bad:
            with self.subTest(content=content[:60]), mock.patch.object(packet, "_git_output", return_value=content) as capture:
                with self.assertRaises(packet.PacketError) as error:
                    packet._git_state(Path("/synthetic-repo"))
            self.assertEqual(str(error.exception), "security review packet refused")
            capture.assert_called_once()

    def test_git_state_accepts_exactly_128_bounded_filter_keys(self):
        names = [f"filter.f{index}.process" for index in range(128)]
        with mock.patch.object(packet, "_git_output", side_effect=[
            ("\0".join(names) + "\0").encode("ascii"), b"a" * 40 + b"\n", b"",
        ]) as capture:
            self.assertEqual(packet._git_state(Path("/synthetic-repo")),
                             {"head": "a" * 40, "worktree_dirty": False})
        expected = [part for name in names for part in ("-c", name + "=")]
        self.assertEqual(capture.call_args_list[1].kwargs, {"overrides": expected})
        self.assertEqual(capture.call_args_list[2].kwargs, {"overrides": expected})

    def test_git_state_rejects_nonhex_nonascii_and_wrong_length_head(self):
        for head in (b"g" * 40, b"a" * 39, b"a" * 41, b"a" * 63, b"a" * 65, b"\xff", b""):
            with self.subTest(head=head), mock.patch.object(packet, "_git_output", side_effect=[b"", head, b""]):
                with self.assertRaises(packet.PacketError) as error:
                    packet._git_state(Path("/synthetic-repo"))
            self.assertEqual(str(error.exception), "security review packet refused")


class GtkContactImportInventoryTests(unittest.TestCase):
    def test_exact_gtk_conversation_sources_are_in_inventory(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("profile_conversation.rs", "profile_conversation_tests.rs"):
                path = "crates/secure-client-gtk-control/src/" + name
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES,
                          packet.MAX_TOTAL_BYTES), (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_exact_ordinary_selection_dispatch_sources_are_in_inventory(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("native_contact_selection_dispatch.rs", "native_client_messages.rs",
                         "native_profile_selection_dispatch_tests.rs"):
                path = "crates/secure-endpoint/src/integration_evidence/" + name
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES,
                          packet.MAX_TOTAL_BYTES), (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_exact_native_selected_message_sources_are_in_inventory(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("native_profile_selected_messages.rs",
                         "native_profile_selected_message_delivery.rs",
                         "native_profile_selected_message_tests.rs"):
                path = "crates/secure-endpoint/src/integration_evidence/" + name
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES,
                          packet.MAX_TOTAL_BYTES), (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_exact_selected_message_parent_sources_are_in_inventory(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("core_conversation_message_source.rs", "core_message_parent.rs",
                         "core_conversation_message_tests.rs"):
                path = "crates/secure-client-session/src/" + name
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES,
                          packet.MAX_TOTAL_BYTES), (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_exact_guarded_conversation_delivery_sources_are_in_inventory(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for prefix, names in (
                ("crates/secure-client-session/src/", (
                    "core_conversation_resources.rs", "core_conversation_delivery.rs",
                    "core_conversation_delivery_tests.rs")),
                ("crates/secure-endpoint/src/integration_evidence/", (
                    "native_profile_conversation_delivery.rs",
                    "native_profile_conversation_delivery_tests.rs")),
            ):
                for name in names:
                    self.assertIn(prefix + name, listed)
                    self.assertTrue(packet._read_file(root_fd, prefix + name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES, packet.MAX_FILE_BYTES,
                          packet.MAX_TOTAL_BYTES), (1410, 1410, FILE_LIMIT, TOTAL_LIMIT))

    def test_exact_native_conversation_resolution_sources_are_in_inventory(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("native_profile_conversation.rs", "native_profile_conversation_tests.rs",
                         "native_conversation_read_tests.rs"):
                path = "crates/secure-endpoint/src/integration_evidence/" + name
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)

    def test_exact_contact_bound_conversation_selection_sources_are_in_inventory(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("core_conversation_selection.rs", "core_conversation_selection_tests.rs"):
                path = "crates/secure-client-session/src/" + name
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)

    def test_fixed_contact_input_driver_and_surface_sources_are_in_exact_inventory(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("profile_import.rs", "profile_import_tests.rs",
                         "profile_contacts.rs", "profile_contact_tests.rs",
                         "profile_contact_surface.rs"):
                path = "crates/secure-client-gtk-control/src/" + name
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)


class SupervisedAbandonmentInventoryTests(unittest.TestCase):
    def test_fixed_supervisor_counter_and_peer_sources_are_in_exact_inventory(self):
        root = Path(__file__).resolve().parents[1]
        root_fd = packet._open_directory(root)
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                "crates/secure-endpoint/src/integration_evidence/native_logind/client_abandonment_fixture_tests.rs",
                "crates/secure-endpoint/src/integration_evidence/native_abandonment_supervised_counter_tests.rs",
                "crates/secure-endpoint/src/bin/client-supervised-abandonment-peer-fixture.rs",
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual(len(listed), 1410)


class GtkContactCampaignInventoryTests(unittest.TestCase):
    def test_actual_gtk_and_native_campaign_sources_are_bounded_inventory_inputs(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                "crates/secure-client-gtk-control/tests/support/gtk-profile-contact.rs",
                "crates/secure-endpoint/src/integration_evidence/native_logind/client_contact_fixture_tests.rs",
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class ClientMessageDraftInventoryTests(unittest.TestCase):
    def test_draft_runtime_and_adversarial_sources_are_bounded_inventory_inputs(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                "crates/secure-endpoint/src/integration_evidence/client_message_draft.rs",
                "crates/secure-endpoint/src/integration_evidence/client_message_draft_tests.rs",
                "crates/secure-endpoint/src/integration_evidence/native_message_draft_read_tests.rs",
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class CoreMessageDraftInventoryTests(unittest.TestCase):
    def test_core_draft_intake_and_adversarial_sources_are_bounded_inventory_inputs(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                "crates/secure-client-session/src/core_message_draft.rs",
                "crates/secure-client-session/src/core_message_draft_tests.rs",
                "crates/secure-client-session/src/core_selected_draft_tests.rs",
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class NativeMessageDraftInventoryTests(unittest.TestCase):
    def test_fixed_native_draft_adapters_and_queue_have_exact_inventory_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-endpoint/src/integration_evidence/native_message_draft_queue.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_drafts.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_selected_drafts.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_draft_tests.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_selected_draft_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class DraftPreviewInventoryTests(unittest.TestCase):
    def test_core_and_fixed_native_draft_delivery_have_exact_inventory_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-client-session/src/core_draft_resources.rs',
                'crates/secure-client-session/src/core_draft_delivery.rs',
                'crates/secure-client-session/src/core_draft_delivery_tests.rs',
                'crates/secure-client-session/src/core_selected_draft_delivery_tests.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_draft_delivery.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_selected_draft_delivery.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_draft_delivery_tests.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_selected_draft_delivery_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class OrdinaryDraftDispatchInventoryTests(unittest.TestCase):
    def test_ordinary_draft_dispatch_and_adversarial_sources_are_bounded_inputs(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            required = {
                'crates/secure-endpoint/src/integration_evidence/native_client_drafts.rs',
                'crates/secure-endpoint/src/integration_evidence/native_client_draft_tests.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_selected_draft_dispatch_tests.rs',
            }
            self.assertTrue(required.issubset(listed))
            for path in sorted(required):
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class GtkComposeInventoryTests(unittest.TestCase):
    def test_compose_controller_widgets_and_adversarial_sources_are_bounded_inputs(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-client-gtk-control/src/profile_compose.rs',
                'crates/secure-client-gtk-control/src/profile_compose_surface.rs',
                'crates/secure-client-gtk-control/src/profile_compose_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class MessageSendIntakeInventoryTests(unittest.TestCase):
    def test_send_intake_and_adversarial_sources_are_bounded_review_inputs(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-client-session/src/core_message_send.rs',
                'crates/secure-client-session/src/core_message_send_portable_tests.rs',
                'crates/secure-client-session/src/core_message_send_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class NativeDraftCommitInventoryTests(unittest.TestCase):
    def test_draft_commit_validation_and_actual_crypto_campaign_sources_are_bounded(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-endpoint/src/integration_evidence/client_message_send.rs',
                'crates/secure-endpoint/src/integration_evidence/client_message_send_tests.rs',
                'crates/secure-endpoint/src/integration_evidence/native_draft_commit_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class AuthenticatedRouteBundleInventoryTests(unittest.TestCase):
    def test_registered_route_sources_and_vectors_are_bounded(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-endpoint/src/integration_evidence/route_bundle.rs',
                'crates/secure-endpoint/src/integration_evidence/route_bundle_wire.rs',
                'crates/secure-endpoint/src/integration_evidence/route_bundle_tests.rs',
                'scripts/validate_secure_route_wire.py',
                'scripts/test_secure_route_wire.py',
                'docs/schemas/secure-v1/vectors/route-bundle-v1.json',
                'docs/TRANSPORTS.md',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class StoredRouteInventoryTests(unittest.TestCase):
    def test_stored_route_sources_are_present_and_bounded(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-repository/src/route_state.rs',
                'crates/secure-repository/src/route_state_codec.rs',
                'crates/secure-repository/src/route_state_tests.rs',
                'crates/secure-endpoint/src/integration_evidence/owned_routes.rs',
                'crates/secure-endpoint/src/integration_evidence/owned_route_tests.rs',
                'crates/secure-endpoint/src/integration_evidence/first_device_routes.rs',
                'crates/secure-endpoint/src/integration_evidence/recovered_device_routes.rs',
                'crates/secure-endpoint/src/integration_evidence/native_first_routes.rs',
                'crates/secure-endpoint/src/integration_evidence/native_recovered_routes.rs',
                'crates/secure-endpoint/src/integration_evidence/native_route_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class RouteIssuanceInventoryTests(unittest.TestCase):
    def test_issuer_sources_are_present_bounded_and_separate_from_runtime_enablement(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ('crates/secure-repository/src/route_publication_tests.rs', 'crates/secure-endpoint/src/integration_evidence/owned_route_issuance.rs', 'crates/secure-endpoint/src/integration_evidence/owned_route_issuance_codec.rs', 'crates/secure-endpoint/src/integration_evidence/owned_route_issuance_tests.rs', 'crates/secure-endpoint/src/integration_evidence/first_device_route_issuance.rs', 'crates/secure-endpoint/src/integration_evidence/recovered_device_route_issuance.rs', 'crates/secure-endpoint/src/integration_evidence/native_first_route_issuance.rs', 'crates/secure-endpoint/src/integration_evidence/native_recovered_route_issuance.rs', 'crates/secure-endpoint/src/integration_evidence/native_route_issuance_tests.rs'):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class MessageSendContextInventoryTests(unittest.TestCase):
    def test_core_clock_context_and_adversarial_sources_are_bounded_review_inputs(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-client-session/src/clock.rs',
                'crates/secure-client-session/src/core_message_send.rs',
                'crates/secure-client-session/src/core_message_send_context.rs',
                'crates/secure-client-session/src/core_message_send_context_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class MessageSendRetirementInventoryTests(unittest.TestCase):
    def test_send_drain_and_both_ancestry_campaigns_are_bounded_review_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-client-session/src/core_message_send_retirement.rs',
                'crates/secure-client-session/src/core_message_send_retirement_tests.rs',
                'crates/secure-client-session/src/core_selected_send_retirement_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES), (FILE_LIMIT, TOTAL_LIMIT))


class StoredDraftSendInventoryTests(unittest.TestCase):
    def test_stored_route_draft_send_has_exact_bounded_implementation_and_cases(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-endpoint/src/integration_evidence/client_stored_draft_send.rs',
                'crates/secure-endpoint/src/integration_evidence/client_stored_draft_send_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativeSendRetentionInventoryTests(unittest.TestCase):
    def test_native_send_retention_has_exact_bounded_sources_and_adversarial_cases(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-client-session/src/core_message_send_source.rs',
                'crates/secure-client-session/src/core_message_send_source_tests.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_draft_send.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_draft_send_tests.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_selected_draft_send.rs',
                'crates/secure-endpoint/src/integration_evidence/native_profile_selected_draft_send_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class CompactSendReceiptInventoryTests(unittest.TestCase):
    def test_compact_send_receipt_has_exact_bounded_sources_and_cases(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-endpoint/src/integration_evidence/client_dm_commit_evidence.rs',
                'crates/secure-endpoint/src/integration_evidence/client_dm_commit_evidence_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class PrecommitSendReceiptInventoryTests(unittest.TestCase):
    def test_precommit_receipt_has_exact_bounded_sources_and_cases(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-endpoint/src/integration_evidence/owned_dm_commit_result.rs',
                'crates/secure-endpoint/src/integration_evidence/client_precommit_receipt_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class SendPreparationBackingInventoryTests(unittest.TestCase):
    def test_send_preparation_backing_has_exact_bounded_sources_and_cases(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                'crates/secure-client-session/src/core_message_send_backing.rs',
                'crates/secure-client-session/src/core_message_send_backing_tests.rs',
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class SendPreparationLifetimeInventoryTests(unittest.TestCase):
    def test_send_preparation_lifetime_cases_have_an_exact_bounded_source(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            name = 'crates/secure-endpoint/src/integration_evidence/tests/preparation_memory.rs'
            self.assertIn(name, listed)
            self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class SendPreparationBoundInventoryTests(unittest.TestCase):
    def test_preflight_and_actual_stored_entry_faults_are_in_exact_inventory(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        for name in ("client_send_preparation.rs", "client_send_preparation_tests.rs",
                     "client_stored_draft_bound_tests.rs"):
            self.assertIn("crates/secure-endpoint/src/integration_evidence/" + name, listed)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativeSendDispatchInventoryTests(unittest.TestCase):
    def test_actual_native_dispatch_and_guards_are_in_exact_inventory(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
        finally:
            os.close(root_fd)
        for name in ("native_message_send_queue.rs", "native_message_send_source.rs",
                     "native_message_send_commit.rs", "native_message_send_dispatch_tests.rs",
                     "native_message_send_size_tests.rs"):
            self.assertIn("crates/secure-endpoint/src/integration_evidence/" + name, listed)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class SendOutcomeInventoryTests(unittest.TestCase):
    def test_core_and_native_outcomes_have_exact_bounded_sources(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in (
                "crates/secure-client-session/src/core_message_send_outcome.rs",
                "crates/secure-client-session/src/core_message_send_outcome_tests.rs",
                "crates/secure-endpoint/src/integration_evidence/native_message_send_outcome.rs",
                "crates/secure-endpoint/src/integration_evidence/native_message_send_outcome_tests.rs",
            ):
                self.assertIn(name, listed)
                self.assertTrue(packet._read_file(root_fd, name))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class OrdinarySendInventoryTests(unittest.TestCase):
    def test_ordinary_send_dispatch_and_adversarial_tests_are_included(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("native_client_sends.rs", "native_client_send_tests.rs"):
                path = "crates/secure-endpoint/src/integration_evidence/" + name
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class GtkSendInventoryTests(unittest.TestCase):
    def test_guarded_gtk_send_sources_are_bounded_and_included(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("profile_send.rs", "profile_send_tests.rs", "profile_send_surface.rs"):
                path = "crates/secure-client-gtk-control/src/" + name
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class GtkSendCampaignInventoryTests(unittest.TestCase):
    def test_actual_send_campaign_sources_are_bounded_and_included(self):
        paths = (
            "crates/secure-client-gtk-control/tests/support/gtk-profile-compose.rs",
            "crates/secure-client-gtk-control/tests/support/gtk-profile-send.rs",
            "crates/secure-endpoint/src/integration_evidence/native_logind/client_send_fixture_tests.rs",
        )
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for path in paths:
                self.assertIn(path, listed)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class RecoveryImportAdmissionInventoryTests(unittest.TestCase):
    def test_import_ownership_and_adversarial_tests_are_exactly_included(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            expected = [
                "crates/secure-endpoint/src/integration_evidence/native_recovery_import_admission.rs",
                "crates/secure-endpoint/src/integration_evidence/native_recovery_import_admission_tests.rs",
            ]
            self.assertEqual([p for p in listed if "/native_recovery_import_admission" in p], expected)
            for path in expected:
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class RecoveryExportAdmissionInventoryTests(unittest.TestCase):
    def test_export_ownership_and_adversarial_tests_are_exactly_included(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            expected = [
                "crates/secure-endpoint/src/integration_evidence/native_recovery_export_admission.rs",
                "crates/secure-endpoint/src/integration_evidence/native_recovery_export_admission_tests.rs",
            ]
            self.assertEqual([p for p in listed if "/native_recovery_export_admission" in p], expected)
            for path in expected:
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativeDmAdmissionInventoryTests(unittest.TestCase):
    def test_native_dm_ownership_and_adversarial_sources_are_exactly_included(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            expected = [
                "crates/secure-endpoint/src/integration_evidence/native_dm_admission.rs",
                "crates/secure-endpoint/src/integration_evidence/native_dm_admission_tests.rs",
                "crates/secure-endpoint/src/integration_evidence/native_dm_backing_tests.rs",
            ]
            self.assertEqual([p for p in listed if "/native_dm_" in p], expected)
            for path in expected:
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativeIncomingAdmissionInventoryTests(unittest.TestCase):
    def test_native_incoming_ownership_preflight_and_adversarial_sources_are_exact(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            expected = [
                "crates/secure-endpoint/src/integration_evidence/native_incoming_ack_admission_tests.rs",
                "crates/secure-endpoint/src/integration_evidence/native_incoming_admission.rs",
                "crates/secure-endpoint/src/integration_evidence/native_incoming_admission_tests.rs",
                "crates/secure-endpoint/src/integration_evidence/native_incoming_backing_tests.rs",
                "crates/secure-endpoint/src/integration_evidence/native_incoming_preparation.rs",
            ]
            self.assertEqual([p for p in listed if "/native_incoming_" in p], expected)
            for path in expected:
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativeAckAdmissionInventoryTests(unittest.TestCase):
    def test_fixed_ack_workspace_and_both_direction_sources_are_exact(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            expected = ['crates/secure-endpoint/src/integration_evidence/native_ack_admission.rs', 'crates/secure-endpoint/src/integration_evidence/native_incoming_ack_admission_tests.rs', 'crates/secure-endpoint/src/integration_evidence/native_received_ack_admission_tests.rs', 'crates/secure-endpoint/src/integration_evidence/native_ack_backing_tests.rs']
            for path in expected:
                self.assertEqual(listed.count(path), 1)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class CarrierPreflightInventoryTests(unittest.TestCase):
    def test_shared_carrier_validation_and_adversarial_sources_are_exact(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("carrier_preflight.rs", "carrier_preflight_tests.rs"):
                path = "crates/secure-repository/src/" + name
                self.assertEqual(listed.count(path), 1)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativeCarrierAdmissionInventoryTests(unittest.TestCase):
    def test_native_carrier_work_and_both_retained_source_tests_are_exact(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("native_carrier_admission.rs", "native_carrier_admission_tests.rs",
                         "native_carrier_ack_admission_tests.rs", "native_carrier_backing_tests.rs"):
                path = "crates/secure-endpoint/src/integration_evidence/" + name
                self.assertEqual(listed.count(path), 1)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativeRouteAdmissionInventoryTests(unittest.TestCase):
    def test_native_route_work_and_both_role_tests_are_exact(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("native_route_admission.rs", "native_route_admission_tests.rs",
                         "native_route_issuance_admission_tests.rs", "native_route_backing_tests.rs"):
                path = "crates/secure-endpoint/src/integration_evidence/" + name
                self.assertEqual(listed.count(path), 1)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativePrekeyAdmissionInventoryTests(unittest.TestCase):
    def test_native_prekey_work_and_both_role_tests_are_exact(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("native_prekey_admission.rs", "native_prekey_admission_tests.rs",
                         "native_prekey_backing_tests.rs"):
                path = "crates/secure-endpoint/src/integration_evidence/" + name
                self.assertEqual(listed.count(path), 1)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativeContactAdmissionInventoryTests(unittest.TestCase):
    def test_native_contact_work_and_both_role_tests_are_exact(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("native_contact_admission.rs", "native_contact_admission_tests.rs",
                         "native_contact_backing_tests.rs",
                         "native_contact_confirmation_admission_tests.rs"):
                path = "crates/secure-endpoint/src/integration_evidence/" + name
                self.assertEqual(listed.count(path), 1)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


class NativeProjectionAdmissionInventoryTests(unittest.TestCase):
    def test_projection_work_and_fixed_test_modules_are_exact(self):
        root_fd = packet._open_directory(Path(__file__).resolve().parents[1])
        try:
            listed = packet._source_files(packet._read_file(root_fd, SOURCE_LIST))
            for name in ("native_projection_admission.rs", "native_projection_backing_tests.rs",
                         "native_projection_model_tests.rs", "native_projection_fault_tests.rs",
                         "native_projection_draft_tests.rs"):
                path = "crates/secure-endpoint/src/integration_evidence/" + name
                self.assertEqual(listed.count(path), 1)
                self.assertTrue(packet._read_file(root_fd, path))
        finally:
            os.close(root_fd)
        self.assertEqual((len(listed), packet.MAX_FILES), (1410, 1410))
        self.assertEqual((packet.MAX_FILE_BYTES, packet.MAX_TOTAL_BYTES),
                         (FILE_LIMIT, TOTAL_LIMIT))


if __name__ == "__main__":
    unittest.main()
