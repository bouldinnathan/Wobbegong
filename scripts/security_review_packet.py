#!/usr/bin/env python3
"""Local exact-source review snapshots, never execution or review authority.

The source list is a reviewed allowlist, not secret detection. No network,
archive import, Git mutation, dependency download or copied-code execution.
Cooperating writers must stop while creating a packet. Two observations catch
ordinary edits; neither hashes nor ownership defeat a hostile same-UID writer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import stat
import subprocess
import time

SOURCE_LIST = "docs/security-review/source-files.v1.json"
SOURCE_SCHEMA = "wobbegong-security-review-source-list-v1"
PACKET_SCHEMA = "wobbegong-security-review-packet-v1"
REQUIRED_FILES = frozenset({"Cargo.toml", "Cargo.lock", "docs/SECURITY_REVIEW_PACKET.md",
                            SOURCE_LIST, "scripts/security_review_packet.py"})
MAX_FILES = 1410
MAX_VISITED_ENTRIES = 4096
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

ALPHA_SOURCE_TREES = (
    "clients/wobbegong-android",
    "clients/wobbegong-secure",
    "crates/carrier-api",
    "crates/secure-wire",
    "crates/wbg-crypto",
    "crates/wbg-daemon",
    "crates/wbg-dht",
    "crates/wbg-e2e-tests",
    "crates/wbg-overlay",
    "crates/wbg-vault",
    "packaging/wobbegong-secure-linux",
    "packaging/wobbegong-secure-windows",
)

# Exact additions to the normal source-file types. This is not a tree export.
ALPHA_REVIEW_ASSETS = frozenset({
    "README.md",
    "licensing/rc-zip/LICENSE-APACHE",
    "licensing/rc-zip/LICENSE-MIT",
    "licensing/rc-zip/README.md",
    "rust-toolchain.toml",
    "clients/wobbegong-android/AndroidManifest.xml",
    "clients/wobbegong-android/README.md",
    "clients/wobbegong-android/build.py",
    "clients/wobbegong-android/res/xml/network_security_config.xml",
    "clients/wobbegong-android/src/org/wobbegong/android/test/AppUpdates.java",
    "clients/wobbegong-android/src/org/wobbegong/android/test/DocumentExport.java",
    "clients/wobbegong-android/src/org/wobbegong/android/test/DocumentPicker.java",
    "clients/wobbegong-android/src/org/wobbegong/android/test/LinkScanner.java",
    "clients/wobbegong-android/src/org/wobbegong/android/test/MailboxCheckService.java",
    "clients/wobbegong-android/src/org/wobbegong/android/test/MailboxProcess.java",
    "clients/wobbegong-android/src/org/wobbegong/android/test/MainActivity.java",
    "clients/wobbegong-android/src/org/wobbegong/android/test/ShareTextActivity.java",
    "clients/wobbegong-android/src/org/wobbegong/android/test/WifiRouterScan.java",
    "clients/wobbegong-android/test_updates.py",
    "clients/wobbegong-android/tests/AndroidManifest.xml",
    "clients/wobbegong-android/tests/LinkedInbox.java",
    "clients/wobbegong-android/tests/linked_inbox.py",
    "clients/wobbegong-android/tests/steps.js",
    "clients/wobbegong-secure/README.md",
    "clients/wobbegong-secure/launch.py",
    "clients/wobbegong-secure/test_client_ui.py",
    "clients/wobbegong-secure/test_real_browser_e2e.py",
    "clients/wobbegong-secure/ui/app.js",
    "clients/wobbegong-secure/ui/gif-coffee.gif",
    "clients/wobbegong-secure/ui/gif-doggie.gif",
    "clients/wobbegong-secure/ui/gif-sprinting.gif",
    "clients/wobbegong-secure/ui/index.html",
    "clients/wobbegong-secure/ui/styles.css",
    "clients/wobbegong-secure/ui/theme.js",
    "clients/wobbegong-secure/ui/video-session.js",
    "clients/wobbegong-secure/ui/youtube-player.html",
    "clients/wobbegong-secure/ui/youtube-player.js",
    "crates/wbg-daemon/src/bin/wobbegong/vault_picker_windows.ps1",
    "crates/wbg-daemon/tests/fixtures/discord-chat-exporter.zip.b64",
    "crates/wbg-daemon/tests/fixtures/discord-data-package.zip.b64",
    "crates/wbg-daemon/tests/fixtures/discrub.zip.b64",
    "packaging/wobbegong-secure-linux/ARCH.md",
    "packaging/wobbegong-secure-linux/DEBIAN.md",
    "packaging/wobbegong-secure-linux/INSTALL.md",
    "packaging/wobbegong-secure-linux/NATIVE_PROFILE_INSTALL.md",
    "packaging/wobbegong-secure-linux/PKGBUILD.in",
    "packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md",
    "packaging/wobbegong-secure-linux/README.md",
    "packaging/wobbegong-secure-linux/RELEASE.md",
    "packaging/wobbegong-secure-linux/RELEASE_README.md.in",
    "packaging/wobbegong-secure-linux/arch.py",
    "packaging/wobbegong-secure-linux/build.py",
    "packaging/wobbegong-secure-linux/debian.py",
    "packaging/wobbegong-secure-linux/install-release.sh",
    "packaging/wobbegong-secure-linux/install-router.sh",
    "packaging/wobbegong-secure-linux/install.sh",
    "packaging/wobbegong-secure-linux/native-headless.service.in",
    "packaging/wobbegong-secure-linux/native_layout.py",
    "packaging/wobbegong-secure-linux/org.wobbegong.WobbegongSecureTest.desktop",
    "packaging/wobbegong-secure-linux/public-router-settings.desktop.in",
    "packaging/wobbegong-secure-linux/public-router.service.in",
    "packaging/wobbegong-secure-linux/public.desktop.in",
    "packaging/wobbegong-secure-linux/release_inventory.py",
    "packaging/wobbegong-secure-linux/release_record.py",
    "packaging/wobbegong-secure-linux/stage-release.py",
    "packaging/wobbegong-secure-linux/test_native_layout.py",
    "packaging/wobbegong-secure-linux/test_portable_channels.py",
    "packaging/wobbegong-secure-linux/test_release_inventory.py",
    "packaging/wobbegong-secure-linux/test_release_record.py",
    "packaging/wobbegong-secure-linux/test_uninstall_release.py",
    "packaging/wobbegong-secure-linux/uninstall-release.sh",
    "packaging/wobbegong-secure-linux/wobbegong-headless.service",
    "packaging/wobbegong-secure-linux/wobbegong-router.service",
    "packaging/wobbegong-secure-windows/INSTALL.md",
    "packaging/wobbegong-secure-windows/install.ps1",
})

# Exact inputs for the optional PIDFD fixture and private crate. This admits
# source transfer only, not neighboring files or build/execution authority.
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

# Exact synthetic workspace candidate and its embedded fixture. This is source
# admission only, not a clients-tree export or build/execution authority.
GTK_RUST_CANDIDATE_SOURCES = frozenset({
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

NATIVE_PROFILE_LAUNCHER_SOURCES = frozenset({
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
})


# Exact pinned dependency and isolated cleanup fixture; no general vendor export.
VODOZEMAC_PATCH_SOURCES = frozenset({
    "testing/pickle_cleanup/Cargo.lock",
    "testing/pickle_cleanup/Cargo.toml",
    "testing/pickle_cleanup/README.md",
    "testing/pickle_cleanup/probe.c",
    "testing/pickle_cleanup/src/main.rs",
    "third_party/VODOZEMAC_PATCH.md",
    "third_party/vodozemac-0.10.0.provenance.json",
    "third_party/vodozemac-0.10.0/.rustfmt.toml",
    "third_party/vodozemac-0.10.0/Cargo.toml",
    "third_party/vodozemac-0.10.0/LICENSE",
    "third_party/vodozemac-0.10.0/README.md",
    "third_party/vodozemac-0.10.0/benches/megolm_benchmark.rs",
    "third_party/vodozemac-0.10.0/benches/olm_benchmark.rs",
    "third_party/vodozemac-0.10.0/clippy.toml",
    "third_party/vodozemac-0.10.0/contrib/zemi.png",
    "third_party/vodozemac-0.10.0/src/cipher/key.rs",
    "third_party/vodozemac-0.10.0/src/cipher/mod.rs",
    "third_party/vodozemac-0.10.0/src/ecies/messages.rs",
    "third_party/vodozemac-0.10.0/src/ecies/mod.rs",
    "third_party/vodozemac-0.10.0/src/ecies/snapshots/vodozemac__ecies__test__snapshot_debug.snap",
    "third_party/vodozemac-0.10.0/src/hazmat/mod.rs",
    "third_party/vodozemac-0.10.0/src/hazmat/olm.rs",
    "third_party/vodozemac-0.10.0/src/lib.rs",
    "third_party/vodozemac-0.10.0/src/megolm/group_session.rs",
    "third_party/vodozemac-0.10.0/src/megolm/inbound_group_session.rs",
    "third_party/vodozemac-0.10.0/src/megolm/message.rs",
    "third_party/vodozemac-0.10.0/src/megolm/mod.rs",
    "third_party/vodozemac-0.10.0/src/megolm/ratchet.rs",
    "third_party/vodozemac-0.10.0/src/megolm/session_config.rs",
    "third_party/vodozemac-0.10.0/src/megolm/session_keys.rs",
    "third_party/vodozemac-0.10.0/src/olm/account/fallback_keys.rs",
    "third_party/vodozemac-0.10.0/src/olm/account/mod.rs",
    "third_party/vodozemac-0.10.0/src/olm/account/one_time_keys.rs",
    "third_party/vodozemac-0.10.0/src/olm/messages/message.rs",
    "third_party/vodozemac-0.10.0/src/olm/messages/mod.rs",
    "third_party/vodozemac-0.10.0/src/olm/messages/pre_key.rs",
    "third_party/vodozemac-0.10.0/src/olm/mod.rs",
    "third_party/vodozemac-0.10.0/src/olm/session/chain_key.rs",
    "third_party/vodozemac-0.10.0/src/olm/session/double_ratchet.rs",
    "third_party/vodozemac-0.10.0/src/olm/session/message_key.rs",
    "third_party/vodozemac-0.10.0/src/olm/session/mod.rs",
    "third_party/vodozemac-0.10.0/src/olm/session/ratchet.rs",
    "third_party/vodozemac-0.10.0/src/olm/session/receiver_chain.rs",
    "third_party/vodozemac-0.10.0/src/olm/session/root_key.rs",
    "third_party/vodozemac-0.10.0/src/olm/session_config.rs",
    "third_party/vodozemac-0.10.0/src/olm/session_keys.rs",
    "third_party/vodozemac-0.10.0/src/olm/shared_secret.rs",
    "third_party/vodozemac-0.10.0/src/olm/snapshots/vodozemac__olm__session_keys__test__snapshot_session_keys_debug.snap",
    "third_party/vodozemac-0.10.0/src/pk_encryption.rs",
    "third_party/vodozemac-0.10.0/src/sas.rs",
    "third_party/vodozemac-0.10.0/src/snapshots/vodozemac__sas__test__snapshot_debug.snap",
    "third_party/vodozemac-0.10.0/src/types/curve25519.rs",
    "third_party/vodozemac-0.10.0/src/types/ed25519.rs",
    "third_party/vodozemac-0.10.0/src/types/mod.rs",
    "third_party/vodozemac-0.10.0/src/types/snapshots/vodozemac__types__curve25519__tests__snapshot_public_key_debug.snap",
    "third_party/vodozemac-0.10.0/src/types/snapshots/vodozemac__types__ed25519__tests__snapshot_public_key_debug.snap",
    "third_party/vodozemac-0.10.0/src/types/snapshots/vodozemac__types__ed25519__tests__snapshot_signature_debug.snap",
    "third_party/vodozemac-0.10.0/src/utilities/libolm_compat.rs",
    "third_party/vodozemac-0.10.0/src/utilities/mod.rs",
})


class PacketError(ValueError):
    def __init__(self):
        super().__init__("security review packet refused")


def _require(condition: bool) -> None:
    if not condition:
        raise PacketError()


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        _require(name not in result)
        result[name] = value
    return result


def _json(data: bytes) -> dict:
    _require(len(data) <= MAX_MANIFEST_BYTES)
    try:
        value = json.loads(data, object_pairs_hook=_unique_object,
                           parse_constant=lambda _: (_ for _ in ()).throw(PacketError()))
    except (ValueError, UnicodeError, RecursionError):
        raise PacketError() from None
    _require(type(value) is dict)
    return value


def _relative(path: object) -> bool:
    if not isinstance(path, str) or not 1 <= len(path) <= 240:
        return False
    # Only these reviewed systemd template names may contain '@'.
    if path in {
        "packaging/wobbegong-secure-linux/wobbegong-revocation-receiver@.service",
        "packaging/wobbegong-secure-linux/wobbegong-revocation-retry@.service",
        "packaging/wobbegong-secure-linux/wobbegong-revocation-retry@.timer",
    }:
        return True
    if re.fullmatch(r"[A-Za-z0-9_./-]+", path) is None:
        return False
    # This fixed set also admits the upstream formatting file and binary logo.
    if path in VODOZEMAC_PATCH_SOURCES:
        return True
    parts = path.split("/")
    if len(parts) > 16:
        return False
    if any(part in ("", ".", "..", "target", "__pycache__", "AGENTS.md")
           or (part.startswith(".") and not (index == 0 and part == ".github"))
           for index, part in enumerate(parts)):
        return False
    if path in {"Cargo.toml", "Cargo.lock", "SECURITY.md", "LICENSE_POLICY.md"}:
        return True
    if (path in ALPHA_REVIEW_ASSETS
            or path in GTK_RUST_CANDIDATE_SOURCES or path in CANDIDATE_MODEL_SOURCES
            or path in NATIVE_PROFILE_LAUNCHER_SOURCES or path in PIDFD_ANCILLARY_SOURCES):
        return True
    # Exact interop and standalone connection experiment inputs only, not a
    # general testing-tree export or permission to build/run those inputs.
    if path in {"testing/crypto_interop/path_hpke_openssl.c",
                "testing/crypto_interop/path_hpke.v1.txt",
                "testing/crypto_interop/olm_reference.py",
                "testing/wayland_connection/Cargo.toml",
                "testing/wayland_connection/Cargo.lock",
                "testing/wayland_connection/README.md",
                "testing/wayland_connection/src/main.rs",
                "testing/gtk_display_connection/probe.c",
                "testing/gtk_display_connection/README.md",
                "testing/gtk_inherited_display/probe.c",
                "testing/gtk_inherited_display/README.md",
                "testing/gtk_owned_display/gtk-4.22.4-owned-fd.patch",
                "testing/gtk_owned_display/probe.c",
                "testing/gtk_owned_display/README.md",
                "testing/native_profile_close/probe.c",
                "testing/native_profile_input/probe.c",
                "testing/native_pam_transaction/module.c"}:
        return True
    return (len(parts) > 1 and parts[0] in {"crates", "docs", "scripts", ".github"}
            and PurePosixPath(path).suffix in {".rs", ".toml", ".json", ".md", ".py",
                                              ".yml", ".js", ".txt", ".cddl"})


def _source_files(data: bytes) -> list[str]:
    value = _json(data)
    _require(set(value) == {"schema", "files"} and value["schema"] == SOURCE_SCHEMA)
    files = value["files"]
    _require(type(files) is list and 1 <= len(files) <= MAX_FILES)
    _require(all(_relative(path) for path in files))
    _require(files == sorted(set(files)) and REQUIRED_FILES <= set(files))
    # No listed file can also be a parent directory of another listed file.
    names = set(files)
    _require(not any(str(parent) in names for path in files
                     for parent in PurePosixPath(path).parents if str(parent) != "."))
    return files


def _open_directory(path: Path, *, private: bool = False) -> int:
    _require(path.is_absolute() and ".." not in path.parts)
    fd = os.open("/", _DIRECTORY_FLAGS)
    try:
        for part in path.parts[1:]:
            child = os.open(part, _DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        metadata = os.fstat(fd)
        if private:
            _require(metadata.st_uid == os.getuid() and stat.S_IMODE(metadata.st_mode) == 0o700)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _parent_fd(root_fd: int, relative: str) -> tuple[int, str]:
    parts = relative.split("/")
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, _DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        raise


def _identity(metadata: os.stat_result) -> tuple:
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns,
            metadata.st_ctime_ns, metadata.st_mode, metadata.st_nlink)


def _read_file(root_fd: int, relative: str) -> bytes:
    parent_fd, leaf = _parent_fd(root_fd, relative)
    try:
        fd = os.open(leaf, _FILE_FLAGS, dir_fd=parent_fd)
        try:
            before = os.fstat(fd)
            _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                     and 0 <= before.st_size <= MAX_FILE_BYTES)
            with os.fdopen(os.dup(fd), "rb") as stream:
                data = stream.read(before.st_size + 1)
            _require(len(data) == before.st_size and _identity(before) == _identity(os.fstat(fd)))
            _require(_identity(before) == _identity(os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)))
            return data
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _git_output(repo: Path, arguments: list[str], *, overrides: list[str] | None = None,
                allowed_exits: tuple[int, ...] = (0,)) -> bytes:
    process = subprocess.Popen(
        ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
         "-c", "core.hooksPath=/dev/null", *(overrides or []), *arguments],
        cwd=repo, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
             "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0"},
    )
    try:
        assert process.stdout is not None
        data = bytearray()
        deadline = time.monotonic() + 10
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                _require(remaining > 0 and bool(selector.select(remaining)))
                chunk = os.read(process.stdout.fileno(), min(65536, MAX_MANIFEST_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                _require(len(data) <= MAX_MANIFEST_BYTES)
        _require(process.wait(timeout=max(0.001, deadline - time.monotonic())) in allowed_exits)
        return bytes(data)
    finally:
        try:
            try:
                if process.poll() is None:
                    process.kill()
            finally:
                process.wait(timeout=5)
        finally:
            if process.stdout is not None:
                process.stdout.close()


def _git_state(repo: Path) -> dict:
    # No status contents or pathnames are retained or echoed. HEAD is only a
    # base revision; it never identifies uncommitted/untracked snapshot bytes.
    # Status can otherwise launch a configured clean/process filter. Enumerate
    # names only and disable those commands for this read-only observation.
    # Raw-byte status may conservatively flag a normally filtered tree dirty.
    filters = _git_output(repo, ["config", "--null", "--name-only", "--get-regexp",
                                  r"^filter\..*\.(clean|process|smudge|required)$"], allowed_exits=(0, 1))
    try:
        names = filters.decode("ascii").split("\0")
    except UnicodeError:
        raise PacketError() from None
    _require(len(names) <= 129 and (not filters or names[-1] == ""))
    _require(not filters or all(names[:-1]))
    overrides = []
    for name in names:
        if name:
            _require(re.fullmatch(r"filter\.[A-Za-z0-9_.-]+\.(clean|process|smudge|required)", name) is not None)
            overrides.extend(["-c", name + ("=false" if name.endswith(".required") else "=")])
    results = []
    for command in (["rev-parse", "--verify", "HEAD"],
                    ["status", "--porcelain=v1", "--untracked-files=normal"]):
        results.append(_git_output(repo, command, overrides=overrides))
    try:
        head = results[0].decode("ascii").strip()
    except UnicodeError:
        raise PacketError() from None
    _require(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head) is not None)
    return {"head": head, "worktree_dirty": bool(results[1])}


def _alpha_checkout_sources(repo: Path, root_fd: int) -> set[str]:
    # A workspace with the shipping daemon needs an explicit, complete list.
    # Older checkouts and synthetic source packets may lack this workspace.
    try:
        parent_fd, name = _parent_fd(root_fd, "crates/wbg-daemon/Cargo.toml")
        try:
            metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        finally:
            os.close(parent_fd)
    except FileNotFoundError:
        return set()
    _require(stat.S_ISREG(metadata.st_mode))

    raw = _git_output(repo, ["ls-files", "--cached", "-z", "--", *ALPHA_SOURCE_TREES])
    _require(raw.endswith(b"\0"))
    tracked = set(raw[:-1].decode("utf-8").split("\0"))
    _require(len(tracked) <= MAX_FILES and all(_relative(name) for name in tracked))
    _require(all(any(name.startswith(tree + "/") for name in tracked) for tree in ALPHA_SOURCE_TREES))
    return tracked


def _write_file(root_fd: int, relative: str, data: bytes) -> None:
    parent_fd, leaf = _parent_fd(root_fd, relative)
    try:
        fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent_fd)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(parent_fd)


def _mkdirs(root_fd: int, relative: str) -> None:
    fd = os.dup(root_fd)
    try:
        for part in relative.split("/"):
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            child = os.open(part, _DIRECTORY_FLAGS, dir_fd=fd)
            metadata = os.fstat(child)
            if not (metadata.st_uid == os.getuid() and stat.S_IMODE(metadata.st_mode) == 0o700):
                os.close(child)
                raise PacketError()
            os.close(fd)
            fd = child
    finally:
        os.close(fd)


def create_packet(repo: Path, output: Path) -> dict:
    """Copy only reviewed listed bytes; never overwrite, execute or transmit.

    An I/O failure after allocation retains an incomplete private directory for
    inspection. No cleanup deletion or successful completion is implied.
    """
    try:
        _require(repo.is_absolute() and output.is_absolute() and output.name not in ("", ".", ".."))
        _require(not output.is_relative_to(repo))
        source_fd = _open_directory(repo)
        try:
            source_list = _read_file(source_fd, SOURCE_LIST)
            files = _source_files(source_list)
            git = _git_state(repo)
            _require(_alpha_checkout_sources(repo, source_fd) <= set(files))
            payloads = {}
            total = 0
            for name in files:
                data = _read_file(source_fd, name)
                total += len(data)
                _require(total <= MAX_TOTAL_BYTES)
                payloads[name] = data
            _require(payloads[SOURCE_LIST] == source_list)
            for name, data in payloads.items():
                _require(_read_file(source_fd, name) == data)
            _require(_git_state(repo) == git)
        finally:
            os.close(source_fd)
        manifest = {"schema": PACKET_SCHEMA, "review_status": "unreviewed",
                    "production_authorization": False, "git": git,
                    "files": [{"path": name, "size": len(data),
                               "sha256": hashlib.sha256(data).hexdigest()}
                              for name, data in payloads.items()]}
        manifest["snapshot_sha256"] = hashlib.sha256(_canonical(manifest)).hexdigest()
        parent_fd = _open_directory(output.parent, private=True)
        try:
            os.mkdir(output.name, 0o700, dir_fd=parent_fd)
            packet_fd = os.open(output.name, _DIRECTORY_FLAGS, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)
        try:
            for name, data in payloads.items():
                path = "source/" + name
                _mkdirs(packet_fd, str(PurePosixPath(path).parent))
                _write_file(packet_fd, path, data)
            # Last file only: partial output cannot carry a success manifest.
            _write_file(packet_fd, "manifest.json", _canonical(manifest) + b"\n")
            os.fsync(packet_fd)
        finally:
            os.close(packet_fd)
        _require(verify_packet(output) == manifest)
        return manifest
    except (OSError, ValueError, subprocess.SubprocessError):
        raise PacketError() from None


def _inventory(root_fd: int) -> set[str]:
    seen = set()
    pending = [(os.dup(root_fd), "")]
    visited = 0
    try:
        while pending:
            fd, prefix = pending.pop()
            try:
                with os.scandir(fd) as directory:
                    for item in directory:
                        visited += 1
                        _require(visited <= MAX_VISITED_ENTRIES and len(prefix.split("/")) <= 32)
                        name = item.name
                        path = prefix + name
                        metadata = os.stat(name, dir_fd=fd, follow_symlinks=False)
                        _require(metadata.st_uid == os.getuid())
                        if stat.S_ISDIR(metadata.st_mode):
                            _require(stat.S_IMODE(metadata.st_mode) == 0o700)
                            seen.add(path + "/")
                            pending.append((os.open(name, _DIRECTORY_FLAGS, dir_fd=fd), path + "/"))
                        else:
                            _require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                                     and stat.S_IMODE(metadata.st_mode) == 0o600)
                            seen.add(path)
            finally:
                os.close(fd)
        return seen
    finally:
        for fd, _ in pending:
            os.close(fd)


def verify_packet(packet: Path, *, expected_commit: str | None = None,
                  expected_snapshot: str | None = None) -> dict:
    """Verify a directory using this trusted tool, never code from the packet."""
    _require((expected_commit is None) == (expected_snapshot is None))
    try:
        root_fd = _open_directory(packet, private=True)
        try:
            encoded = _read_file(root_fd, "manifest.json")
            manifest = _json(encoded)
            _require(set(manifest) == {"schema", "review_status", "production_authorization",
                                       "git", "files", "snapshot_sha256"})
            _require(encoded == _canonical(manifest) + b"\n")
            _require(manifest["schema"] == PACKET_SCHEMA and manifest["review_status"] == "unreviewed"
                     and manifest["production_authorization"] is False)
            git = manifest["git"]
            _require(type(git) is dict and set(git) == {"head", "worktree_dirty"})
            _require(type(git["head"]) is str and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", git["head"]) is not None
                     and type(git["worktree_dirty"]) is bool)
            digest = manifest["snapshot_sha256"]
            _require(type(digest) is str and HEX.fullmatch(digest) is not None)
            if expected_commit is not None:
                _require(git["head"] == expected_commit and git["worktree_dirty"] is False
                         and digest == expected_snapshot)
            core = {key: value for key, value in manifest.items() if key != "snapshot_sha256"}
            _require(hashlib.sha256(_canonical(core)).hexdigest() == digest)
            entries = manifest["files"]
            _require(type(entries) is list and 1 <= len(entries) <= MAX_FILES)
            names, total = [], 0
            for entry in entries:
                _require(type(entry) is dict and set(entry) == {"path", "size", "sha256"})
                _require(_relative(entry["path"]) and type(entry["size"]) is int
                         and 0 <= entry["size"] <= MAX_FILE_BYTES and type(entry["sha256"]) is str
                         and HEX.fullmatch(entry["sha256"]) is not None)
                total += entry["size"]
                _require(total <= MAX_TOTAL_BYTES)
                names.append(entry["path"])
            _require(names == sorted(set(names)) and REQUIRED_FILES <= set(names))
            expected = {"manifest.json", "source/"}
            for name in names:
                path = PurePosixPath("source") / name
                expected.add(str(path))
                expected.update(str(parent) + "/" for parent in path.parents if str(parent) != ".")
            _require(_inventory(root_fd) == expected)
            for entry in entries:
                data = _read_file(root_fd, "source/" + entry["path"])
                _require(len(data) == entry["size"] and hashlib.sha256(data).hexdigest() == entry["sha256"])
                if entry["path"] == SOURCE_LIST:
                    _require(_source_files(data) == names)
            return manifest
        finally:
            os.close(root_fd)
    except (OSError, ValueError, TypeError, KeyError):
        raise PacketError() from None


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise PacketError()


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("create").add_argument("--output", type=Path, required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("--packet", type=Path, required=True)
    verify.add_argument("--expected-commit", help="full Git commit obtained from the publisher")
    verify.add_argument("--expected-snapshot", help="snapshot SHA-256 obtained from the publisher")
    try:
        options = parser.parse_args(argv)
        if options.command == "create":
            manifest = create_packet(Path(__file__).resolve().parent.parent, options.output)
        else:
            manifest = verify_packet(options.packet, expected_commit=options.expected_commit,
                                     expected_snapshot=options.expected_snapshot)
    except PacketError:
        print("SECURITY_REVIEW_PACKET_REFUSED")
        return 1
    print("SECURITY_REVIEW_PACKET_CREATED" if options.command == "create" else "SECURITY_REVIEW_PACKET_VERIFIED")
    print("SNAPSHOT_SHA256=" + manifest["snapshot_sha256"])
    print("REVIEW_STATUS=UNREVIEWED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
