#!/usr/bin/env python3
"""Build, verify, and install private test packages or prepare an install invite."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit
import zipfile


MANIFEST_NAME = "wobbegong-packages.v1.json"
PACKAGE_SUFFIXES = (".tar.gz", ".zip", ".apk", ".deb", ".pkg.tar.zst")
REVOCATIONS_NAME = "test-package-revocations.krl"
REVOCATION_POLICY_NAME = "test-package-revocation-policy.v1.json"
REVOCATION_POLICY_LOCK = "test-package-revocation-policy.lock"
REVOCATION_NAMESPACE = "wobbegong-private-test-package-revocations-v1"
REVOCATION_AUTHORITY = "wobbegong-private-package-revocation-authority"
SIGNATURE_NAMESPACE = "wobbegong-private-test-packages-v1"
PUBLISHER = "wobbegong-private-package-publisher"
MAX_MANIFEST_BYTES = 16 * 1024
MAX_INVENTORY_BYTES = 4 * 1024 * 1024
MAX_KEY_OR_SIGNATURE_BYTES = 4 * 1024
MAX_REVOCATIONS_BYTES = 1024 * 1024
MAX_REVOCATION_POLICY_BYTES = 2 * MAX_REVOCATIONS_BYTES + 3 * MAX_KEY_OR_SIGNATURE_BYTES
OPENSSH_KRL_MAGIC = b"SSHKRL\n\0"
MAX_REVOCATION_AGE_SECONDS = 7 * 24 * 60 * 60
MAX_REVOCATION_CLOCK_SKEW_SECONDS = 5 * 60
MAX_INSTALL_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_INSTALL_UNPACKED_BYTES = 512 * 1024 * 1024
LINUX_INSTALL_FILES = {"install.sh", "SHA256SUMS", "bin/wobbegong", "bin/wbgd", "bin/wbg"}
LINUX_USER_SERVICE = "wobbegong-headless.service"
LINUX_ROUTER_FILES = {"install-router.sh", "wobbegong-router.service"}
LINUX_ARCHIVE_FILES = LINUX_INSTALL_FILES | LINUX_ROUTER_FILES | {
    "INSTALL.md", "LICENSE_POLICY.md", "THIRD_PARTY_NOTICES.txt", "build.json", LINUX_USER_SERVICE,
}
NATIVE_PROFILE_PROGRAMS = (
    "wobbegong-native-profile-launcher", "wobbegong-encrypted-profile-client",
    "wobbegong-device-recovery", "wobbegong-authentication-ceremony-host",
    "wobbegong-authentication-prompt", "wobbegong-native-authentication-worker",
    "wobbegong-client-exec-evidence", "wobbegong-native-attempt-service",
)
NATIVE_PROFILE_INSTALL_FILES = {"install.sh", "SHA256SUMS"} | {
    f"bin/{name}" for name in NATIVE_PROFILE_PROGRAMS
}
NATIVE_PROFILE_ARCHIVE_FILES = NATIVE_PROFILE_INSTALL_FILES | {
    "INSTALL.md", "LICENSE_POLICY.md", "THIRD_PARTY_NOTICES.txt", "build.json",
    "wobbegong-revocation-receiver@.service", "wobbegong-revocation-retry@.service",
    "wobbegong-revocation-retry@.timer",
}
WINDOWS_INSTALL_FILES = {
    "install.ps1", "SHA256SUMS", "bin/wobbegong.exe", "bin/wbgd.exe", "bin/wbg.exe", "bin/libunwind.dll",
}
WINDOWS_ARCHIVE_FILES = WINDOWS_INSTALL_FILES | {
    "INSTALL.md", "LICENSE_POLICY.md", "THIRD_PARTY_NOTICES.txt", "build.json", "LLVM-MinGW-LICENSE.txt",
}


def commit_id(value):
    if re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value) is None:
        raise ValueError("expected the full lowercase Git commit ID")
    return value


def snapshot_digest(source, snapshot, size):
    remaining = size
    digest = hashlib.sha256()
    while remaining:
        block = source.read(min(remaining, 1024 * 1024))
        if not block:
            raise ValueError("package size changed while reading")
        snapshot.write(block)
        digest.update(block)
        remaining -= len(block)
    if source.read(1):
        raise ValueError("package size changed while reading")
    return digest.hexdigest()


def describe_artifact(path, expected_size=None, *, snapshot=None):
    if not path.is_file():
        raise ValueError("package must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as package:
        info = os.fstat(package.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("package must be a regular file")
        size = info.st_size
        if expected_size is not None and size != expected_size:
            raise ValueError("package size differs from the manifest")
        digest = (
            hashlib.file_digest(package, "sha256").hexdigest()
            if snapshot is None else snapshot_digest(package, snapshot, size)
        )
    return {"size_bytes": size, "sha256": digest}


def write_manifest(output, revision, artifacts):
    entries = {path.name: describe_artifact(path) for path in artifacts}
    if not entries or len(entries) != len(artifacts):
        raise ValueError("expected one or more distinctly named packages")
    document = {
        "format": SIGNATURE_NAMESPACE,
        "source_commit": commit_id(revision),
        "artifacts": entries,
    }
    manifest = output / MANIFEST_NAME
    with manifest.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(document, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return manifest


def read_bounded(path, maximum, label):
    if not path.is_file():
        raise ValueError(f"{label} must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError(f"{label} must be a regular file")
        content = stream.read(maximum + 1)
    if not content or len(content) > maximum:
        raise ValueError(f"{label} is empty or exceeds its size limit")
    return content


def read_optional_trust_file(path, maximum, label):
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    return read_bounded(path, maximum, label)


def parse_revocation_policy(raw, publisher_fields):
    settings = json.loads(raw, object_pairs_hook=unique_fields)
    if (not isinstance(settings, dict)
            or set(settings) - {"authority_key", "minimum_version", "accepted"}
            or not isinstance(settings.get("authority_key"), str)
            or type(settings.get("minimum_version")) is not int
            or not 0 < settings["minimum_version"] < 2**64):
        raise ValueError("invalid pinned revocation policy")
    authority_fields = ed25519_fields(settings["authority_key"].encode("utf-8"), "revocation authority")
    if authority_fields == publisher_fields:
        raise ValueError("the revocation authority must use a separate key from the publisher")
    return settings, authority_fields


def read_installed_revocations(public_key, settings, *, updating=False):
    if "accepted" in settings:
        accepted = settings["accepted"]
        if (not isinstance(accepted, dict) or set(accepted) != {"krl", "signature"}
                or not all(isinstance(value, str) for value in accepted.values())):
            raise ValueError("invalid accepted revocation list")
        content = base64.b64decode(accepted["krl"], validate=True)
        signature = base64.b64decode(accepted["signature"], validate=True)
        if not 0 < len(content) <= MAX_REVOCATIONS_BYTES or not 0 < len(signature) <= MAX_KEY_OR_SIGNATURE_BYTES:
            raise ValueError("accepted revocation list or signature exceeds its size limit or is empty")
        return content, signature

    path = public_key.with_name(REVOCATIONS_NAME)
    content = read_optional_trust_file(path, MAX_REVOCATIONS_BYTES, "publisher revocation list")
    if content is None:
        return None
    signature = read_optional_trust_file(path.with_suffix(".krl.sig"), MAX_KEY_OR_SIGNATURE_BYTES,
                                         "publisher revocation signature")
    if signature is None:
        if updating:
            # An unsigned legacy KRL has no authority over the first signed update.
            return None
        raise ValueError("publisher revocation signature must be a regular file")
    return content, signature


def verify_signed_revocations(content, signature, authority_fields, minimum_version, *, check_age=True):
    if not content.startswith(OPENSSH_KRL_MAGIC):
        raise ValueError("publisher revocation list must be an OpenSSH KRL")
    verify_signature(content, signature, authority_fields, signer=REVOCATION_AUTHORITY,
                     namespace=REVOCATION_NAMESPACE, label="revocation list", key_label="revocation authority")

    # OpenSSH PROTOCOL.krl places the list version and generation time in the signed header.
    header = struct.Struct(">IQQ")
    if len(content) < len(OPENSSH_KRL_MAGIC) + header.size:
        raise ValueError("invalid signed revocation list header")
    format_version, serial, generated = header.unpack_from(content, len(OPENSSH_KRL_MAGIC))
    if format_version != 1:
        raise ValueError("unsupported signed revocation list format")
    if serial < minimum_version:
        raise ValueError("signed revocation list is below the pinned minimum version")
    if check_age:
        age = int(time.time()) - generated
        if age < -MAX_REVOCATION_CLOCK_SKEW_SECONDS:
            raise ValueError("signed revocation list is dated in the future")
        if age > MAX_REVOCATION_AGE_SECONDS:
            raise ValueError("signed revocation list has expired")
    return serial


def read_publisher_revocations(public_key, publisher_fields):
    policy = read_optional_trust_file(public_key.with_name(REVOCATION_POLICY_NAME),
                                      MAX_REVOCATION_POLICY_BYTES, "pinned revocation policy")
    if policy is None:
        content = read_optional_trust_file(public_key.with_name(REVOCATIONS_NAME),
                                           MAX_REVOCATIONS_BYTES, "publisher revocation list")
        if content is not None and not content.startswith(OPENSSH_KRL_MAGIC):
            raise ValueError("publisher revocation list must be an OpenSSH KRL")
        return content
    settings, authority_fields = parse_revocation_policy(policy, publisher_fields)
    installed = read_installed_revocations(public_key, settings)
    if installed is None:
        raise ValueError("the pinned revocation policy requires a signed publisher revocation list")
    content, signature = installed
    verify_signed_revocations(content, signature, authority_fields, settings["minimum_version"])
    return content


def validate_krl(content):
    with tempfile.TemporaryDirectory(prefix="wbg-package-revocations-") as directory:
        krl = Path(directory) / "publisher.krl"
        krl.write_bytes(content)
        result = subprocess.run([str(system_ssh_keygen()), "-Q", "-l", "-f", str(krl)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
    if result.returncode:
        raise ValueError("OpenSSH could not read the signed revocation list")


def write_revocation_policy(path, settings):
    stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".wbg-revocations-", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump(settings, stream)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if sys.platform == "linux":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def update_revocations(krl, signature, public_key, *, enrollment_policy=None):
    content = read_bounded(krl, MAX_REVOCATIONS_BYTES, "publisher revocation list")
    detached = read_bounded(signature, MAX_KEY_OR_SIGNATURE_BYTES, "publisher revocation signature")
    publisher = ed25519_fields(read_bounded(public_key, MAX_KEY_OR_SIGNATURE_BYTES, "publisher key"), "publisher")
    path = public_key.with_name(REVOCATION_POLICY_NAME)
    # Serialize the read/compare/write so a concurrent older update cannot win.
    with public_key.with_name(REVOCATION_POLICY_LOCK).open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        policy = read_optional_trust_file(path, MAX_REVOCATION_POLICY_BYTES, "pinned revocation policy")
        if enrollment_policy is not None:
            if policy is not None:
                raise ValueError("a revocation policy is already enrolled; use --update-revocations")
            policy = read_bounded(enrollment_policy, MAX_REVOCATION_POLICY_BYTES, "initial revocation policy")
        elif policy is None:
            raise ValueError("no pinned revocation policy; first use --enroll-revocations")
        settings, authority = parse_revocation_policy(policy, publisher)
        if enrollment_policy is not None and "accepted" in settings:
            raise ValueError("the initial policy must contain only the authority key and minimum version")
        serial = verify_signed_revocations(content, detached, authority, settings["minimum_version"])
        installed = (read_installed_revocations(public_key, settings, updating=True)
                     if enrollment_policy is None else None)
        if installed is not None:
            installed_serial = verify_signed_revocations(*installed, authority, 1, check_age=False)
            if serial < installed_serial:
                raise ValueError("signed revocation list is older than the installed version")
            if serial == installed_serial and content != installed[0]:
                raise ValueError("different signed revocation lists have the same version")
        validate_krl(content)
        settings["minimum_version"] = serial
        settings["accepted"] = {
            "krl": base64.b64encode(content).decode("ascii"),
            "signature": base64.b64encode(detached).decode("ascii"),
        }
        write_revocation_policy(path, settings)
        return serial


def system_ssh_keygen():
    if os.name == "nt":
        system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        executable = system_root / "System32" / "OpenSSH" / "ssh-keygen.exe"
    else:
        executable = Path("/usr/bin/ssh-keygen")
    if not executable.is_absolute() or not executable.is_file():
        raise ValueError("install the system OpenSSH client to verify package signatures")
    return executable


def ed25519_fields(pinned_key, label):
    lines = pinned_key.strip().splitlines()
    fields = lines[0].split(maxsplit=2) if len(lines) == 1 else []
    # A raw OpenSSH Ed25519 public-key blob is 51 bytes, so its base64 has no padding.
    if (len(fields) < 2 or fields[0] != b"ssh-ed25519"
            or re.fullmatch(rb"[A-Za-z0-9+/]{68}", fields[1]) is None):
        raise ValueError(f"the pinned {label} key must be a single OpenSSH Ed25519 public key")
    return fields[:2]


def verify_signature(content, signature, key_fields, *, signer=PUBLISHER, namespace=SIGNATURE_NAMESPACE,
                     label="manifest", key_label="publisher", revocations=None):
    # Use the system's sticky directory on Linux even if TMPDIR points at a shared worktree.
    temp_root = "/tmp" if platform.system() == "Linux" else None
    with tempfile.TemporaryDirectory(prefix="wbg-package-signature-", dir=temp_root) as directory:
        allowed_signers = Path(directory) / "allowed_signers"
        allowed_signers.write_bytes(signer.encode("ascii") + b" " + b" ".join(key_fields) + b"\n")
        detached = Path(directory) / "signature"
        detached.write_bytes(signature)
        command = [str(system_ssh_keygen()), "-Y", "verify", "-f", str(allowed_signers),
                   "-I", signer, "-n", namespace, "-s", str(detached)]
        if revocations is not None:
            krl = Path(directory) / "publisher.krl"
            krl.write_bytes(revocations)
            command.extend(["-r", str(krl)])
        result = subprocess.run(command, input=content, capture_output=True, timeout=10, check=False)
    if result.returncode:
        detail = " and local revocation list" if revocations is not None else ""
        raise ValueError(f"{label} signature did not verify with the pinned {key_label} key" + detail)


def unique_fields(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("verification metadata contains a duplicate field")
        result[key] = value
    return result


def read_verified_manifest(manifest, signature, public_key, expected_commit):
    """Authenticate the manifest and bind it to an independently approved commit."""
    revision = commit_id(expected_commit)
    raw_manifest = read_bounded(manifest, MAX_MANIFEST_BYTES, "manifest")
    publisher_fields = ed25519_fields(read_bounded(public_key, MAX_KEY_OR_SIGNATURE_BYTES, "publisher key"),
                                      "publisher")
    verify_signature(
        raw_manifest,
        read_bounded(signature, MAX_KEY_OR_SIGNATURE_BYTES, "signature"),
        publisher_fields,
        revocations=read_publisher_revocations(public_key, publisher_fields),
    )
    document = json.loads(raw_manifest, object_pairs_hook=unique_fields)
    if not isinstance(document, dict) or document.get("format") != SIGNATURE_NAMESPACE:
        raise ValueError("unsupported signed manifest format")
    if document.get("source_commit") != revision:
        raise ValueError("signed source commit differs from the expected commit")
    return document


def signed_artifact_entry(document, name):
    """Return the exact asset entry from an already authenticated manifest."""
    artifacts = document.get("artifacts")
    entry = artifacts.get(name) if isinstance(artifacts, dict) else None
    if not isinstance(entry, dict):
        raise ValueError("package filename is absent from the signed manifest")
    size = entry.get("size_bytes")
    if type(size) is not int or size < 0:
        raise ValueError("signed package size is invalid")
    return entry


def verify_manifest_artifact(artifact, document, *, snapshot=None):
    """Check one file against an already authenticated manifest."""
    entry = signed_artifact_entry(document, artifact.name)
    size = entry["size_bytes"]
    if snapshot is not None and not 0 < size <= MAX_INSTALL_ARCHIVE_BYTES:
        raise ValueError("signed archive exceeds the install size limit or is empty")
    if describe_artifact(artifact, expected_size=size, snapshot=snapshot) != entry:
        raise ValueError("package checksum differs from the signed manifest")
    return entry


def verify_package(artifact, manifest, signature, public_key, expected_commit, *, snapshot=None):
    document = read_verified_manifest(manifest, signature, public_key, expected_commit)
    verify_manifest_artifact(artifact, document, snapshot=snapshot)
    return document["source_commit"]


def verify_review_candidate(artifact, manifest, signature, public_key, expected_commit, packet, snapshot_sha):
    """Verify the pinned source and signed package inventory without executing the package."""
    from package_sbom import sbom_path
    from security_review_packet import PacketError, verify_packet

    revision = commit_id(expected_commit)
    if not artifact.name.endswith(PACKAGE_SUFFIXES):
        raise ValueError("candidate review requires a package file")
    try:
        verify_packet(packet, expected_commit=revision, expected_snapshot=snapshot_sha)
    except PacketError:
        raise ValueError("source review packet does not match the pinned candidate") from None

    signed = read_verified_manifest(manifest, signature, public_key, revision)
    package_entry = verify_manifest_artifact(artifact, signed)
    inventory_file = sbom_path(artifact)
    inventory = read_bounded(inventory_file, MAX_INVENTORY_BYTES, "package inventory")
    inventory_entry = {"size_bytes": len(inventory), "sha256": hashlib.sha256(inventory).hexdigest()}
    if inventory_entry != signed_artifact_entry(signed, inventory_file.name):
        raise ValueError("package inventory differs from the signed manifest")

    try:
        bom = json.loads(inventory, object_pairs_hook=unique_fields)
        metadata = bom["metadata"]
        component = metadata["component"]
        properties = metadata["properties"]
        revisions = [item["value"] for item in properties if item["name"] == "wobbegong:source-commit"]
        modified = [item["value"] for item in properties if item["name"] == "wobbegong:tracked-source-modified"]
        if (bom["bomFormat"] == "CycloneDX" and component["name"] == artifact.name
                and {"alg": "SHA-256", "content": package_entry["sha256"]} in component["hashes"]
                and revisions == [revision] and modified == ["false"]):
            return revision, package_entry["sha256"], inventory_entry["sha256"]
    except (KeyError, TypeError):
        pass
    raise ValueError("package inventory does not identify the same package and clean commit")


def unpack_linux_installer(snapshot, destination, archive_root, *, user_service=False, native_profile=False,
                           router=False):
    if native_profile and (user_service or router):
        raise ValueError("native profile tools do not include the managed node services")
    allowed = NATIVE_PROFILE_ARCHIVE_FILES if native_profile else LINUX_ARCHIVE_FILES
    required = (NATIVE_PROFILE_INSTALL_FILES if native_profile else
                LINUX_INSTALL_FILES | ({LINUX_USER_SERVICE} if user_service else set()))
    if router:
        required |= LINUX_ROUTER_FILES
    members = {f"{archive_root}/{name}": name for name in allowed}
    seen = set()
    unpacked = 0
    (destination / "bin").mkdir()
    with tarfile.open(fileobj=snapshot, mode="r|gz") as archive:
        for member in archive:
            name = members.get(member.name)
            if (name is None or name in seen or not member.isreg()
                    or member.issparse() or member.size < 0):
                raise ValueError("Linux package has an unexpected archive member")
            seen.add(name)
            unpacked += member.size
            if unpacked > MAX_INSTALL_UNPACKED_BYTES:
                raise ValueError("Linux package exceeds the unpacked size limit")
            if name in required:
                with archive.extractfile(member) as source, (destination / name).open("xb") as output:
                    shutil.copyfileobj(source, output)
    if not required <= seen:
        raise ValueError("Linux package is missing installer files")


def install_linux_package(artifact, manifest, signature, public_key, expected_commit, *,
                          user_service=False, data_dir=None, desktop=False, router=None):
    if platform.system() != "Linux":
        raise ValueError("the verified installer requires Linux")
    revision = commit_id(expected_commit)
    archive_root = f"wobbegong-secure-private-{revision[:12]}-linux-{platform.machine()}"
    if artifact.name != f"{archive_root}.tar.gz":
        raise ValueError("choose the Linux test archive for this machine and source commit")
    with tempfile.TemporaryFile() as snapshot:
        verify_package(artifact, manifest, signature, public_key, revision, snapshot=snapshot)
        snapshot.seek(0)
        with tempfile.TemporaryDirectory(prefix="wbg-package-install-") as directory:
            stage = Path(directory)
            unpack_linux_installer(snapshot, stage, archive_root, user_service=user_service,
                                   router=router is not None)
            print(f"Verified {artifact.name} for {revision}", flush=True)
            command = ["/bin/sh", str(stage / "install.sh")]
            if user_service:
                command.append("--headless-service")
                if data_dir is not None:
                    command.extend(["--data-dir", str(data_dir)])
            elif router is not None:
                command.extend(["--router", *router])
            elif desktop:
                command.append("--desktop")
            subprocess.run(command, check=True)
            if router is not None and desktop:
                subprocess.run(["/bin/sh", str(stage / "install.sh"), "--desktop"], check=True)


def linux_first_install_command(artifact, manifest, signature, public_key, expected_commit, download_url):
    """Prepare one command for an independently authorized, exact Linux package."""
    revision = commit_id(expected_commit)
    asset = re.fullmatch(rf"wobbegong-secure-private-{revision[:12]}-linux-(x86_64|aarch64)\.tar\.gz",
                         artifact.name)
    if asset is None:
        raise ValueError("choose the desktop Linux archive for the approved source commit")
    try:
        parsed_url = urlsplit(download_url)
        port = parsed_url.port
    except ValueError:
        raise ValueError("provide a valid HTTPS package URL") from None
    if (not re.fullmatch(r"https://[^\s\x00-\x1f\x7f?#]+", download_url)
            or not parsed_url.hostname or parsed_url.username is not None):
        raise ValueError("use an HTTPS package URL without embedded credentials, a query, or a fragment")
    if port == 0:
        raise ValueError("the HTTPS package URL must use a valid port")

    archive_root = artifact.name.removesuffix(".tar.gz")
    document = read_verified_manifest(manifest, signature, public_key, revision)
    with tempfile.TemporaryFile() as snapshot, tempfile.TemporaryDirectory(prefix="wbg-invite-") as directory:
        entry = verify_manifest_artifact(artifact, document, snapshot=snapshot)
        snapshot.seek(0)
        stage = Path(directory)
        unpack_linux_installer(snapshot, stage, archive_root)
        installer = read_bounded(stage / "install.sh", 128 * 1024, "desktop installer")
        if b"--first-desktop" not in installer:
            raise ValueError("this archive predates the curl first-install flow")

    architecture = asset[1]
    size = entry["size_bytes"]
    digest = shlex.quote(entry["sha256"])
    url = shlex.quote(download_url)
    return f"""(
  set -eu
  umask 077
  if [ "$(uname -s):$(uname -m)" != 'Linux:{architecture}' ]; then
    printf '%s\\n' 'This Wobbegong invite is for Linux {architecture}.' >&2
    exit 1
  fi
  work=$(mktemp -d "${{TMPDIR:-/tmp}}/wobbegong-install.XXXXXXXX")
  trap 'rm -rf -- "$work"' EXIT
  trap 'exit 1' HUP INT TERM
  printf '%s\\n' 'Downloading Wobbegong…'
  curl --disable --fail --silent --show-error --location \\
    --proto '=https' --proto-redir '=https' --max-redirs 5 \\
    --connect-timeout 15 --max-time 180 --max-filesize {size} \\
    --output "$work/package.tar.gz" -- {url}
  cd "$work"
  if ! printf '%s  %s\\n' {digest} package.tar.gz | sha256sum --check --status; then
    printf '%s\\n' 'The downloaded package does not match this Wobbegong invite.' >&2
    exit 1
  fi
  tar --extract --gzip --file package.tar.gz --no-same-owner --no-same-permissions
  /bin/sh "./{archive_root}/install.sh" --first-desktop
)"""


def install_native_profile_package(artifact, manifest, signature, public_key, expected_commit):
    if platform.system() != "Linux":
        raise ValueError("the verified native profile installer requires Linux")
    revision = commit_id(expected_commit)
    archive_root = f"wobbegong-native-profile-private-{revision[:12]}-linux-{platform.machine()}"
    if artifact.name != f"{archive_root}.tar.gz":
        raise ValueError("choose the native profile archive for this machine and source commit")
    with tempfile.TemporaryFile() as snapshot:
        verify_package(artifact, manifest, signature, public_key, revision, snapshot=snapshot)
        snapshot.seek(0)
        with tempfile.TemporaryDirectory(prefix="wbg-package-install-") as directory:
            stage = Path(directory)
            unpack_linux_installer(snapshot, stage, archive_root, native_profile=True)
            print(f"Verified {artifact.name} for {revision}", flush=True)
            subprocess.run(["/bin/sh", str(stage / "install.sh"), "--native-profile-tools"], check=True)


def install_linux_native_package(artifact, manifest, signature, public_key, expected_commit):
    if platform.system() != "Linux" or platform.machine().lower() not in ("amd64", "x86_64"):
        raise ValueError("the verified Debian and Arch packages require x86-64 Linux")
    revision = commit_id(expected_commit)
    short_commit = revision[:12]
    package = "wobbegong-secure-private"
    debian = rf"{package}_[0-9][0-9A-Za-z.+~-]*~test\.[0-9]+\+git\.{short_commit}-1_amd64\.deb"
    arch = rf"{package}-[0-9][0-9A-Za-z.+]*\.r[0-9]+\.g{short_commit}-1-x86_64\.pkg\.tar\.zst"
    if re.fullmatch(debian, artifact.name):
        command = ["/usr/bin/apt-get", "install"]
    elif re.fullmatch(arch, artifact.name):
        command = ["/usr/bin/pacman", "-U"]
    else:
        raise ValueError("choose the Debian or Arch test package for this machine and source commit")
    if not Path(command[0]).is_file():
        raise ValueError(f"this package requires {Path(command[0]).name}")
    if os.geteuid() != 0:
        command = ["/usr/bin/sudo", "--", *command]

    with tempfile.TemporaryDirectory(prefix="wbg-package-install-", dir="/tmp") as directory:
        staged = Path(directory) / artifact.name
        with staged.open("xb") as snapshot:
            verify_package(artifact, manifest, signature, public_key, revision, snapshot=snapshot)
        print(f"Verified {artifact.name} for {revision}", flush=True)
        subprocess.run([*command, "--", str(staged)], cwd="/", check=True)


def unpack_windows_installer(snapshot, destination, archive_root):
    members = {f"{archive_root}/{name}": name for name in WINDOWS_ARCHIVE_FILES}
    seen = set()
    unpacked = 0
    (destination / "bin").mkdir()
    with zipfile.ZipFile(snapshot) as archive:
        for entry in archive.infolist():
            name = members.get(entry.orig_filename)
            file_type = stat.S_IFMT(entry.external_attr >> 16)
            if (name is None or name in seen or file_type not in (0, stat.S_IFREG)
                    or entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                raise ValueError("Windows package has an unexpected archive member")
            seen.add(name)
            unpacked += entry.file_size
            if unpacked > MAX_INSTALL_UNPACKED_BYTES:
                raise ValueError("Windows package exceeds the unpacked size limit")
            if name in WINDOWS_INSTALL_FILES:
                with archive.open(entry) as source, (destination / name).open("xb") as output:
                    shutil.copyfileobj(source, output)
    if not WINDOWS_INSTALL_FILES <= seen:
        raise ValueError("Windows package is missing installer files")


def system_powershell():
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    executable = system_root / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not executable.is_absolute() or not executable.is_file():
        raise ValueError("the verified Windows installer requires Windows PowerShell")
    return executable


def install_windows_package(artifact, manifest, signature, public_key, expected_commit, *, desktop=False):
    if platform.system() != "Windows" or platform.machine().lower() not in ("amd64", "x86_64"):
        raise ValueError("the verified installer requires x64 Windows")
    revision = commit_id(expected_commit)
    archive_root = f"wobbegong-secure-private-{revision[:12]}-windows-x86_64"
    if artifact.name != f"{archive_root}.zip":
        raise ValueError("choose the Windows x64 test archive for this source commit")
    app_data = Path(os.environ.get("LOCALAPPDATA", ""))
    if not app_data.is_absolute() or not app_data.is_dir():
        raise ValueError("LOCALAPPDATA must be an existing absolute directory")
    with tempfile.TemporaryFile(dir=app_data) as snapshot:
        verify_package(artifact, manifest, signature, public_key, revision, snapshot=snapshot)
        snapshot.seek(0)
        with tempfile.TemporaryDirectory(prefix="wbg-package-install-", dir=app_data) as directory:
            stage = Path(directory)
            unpack_windows_installer(snapshot, stage, archive_root)
            print(f"Verified {artifact.name} for {revision}", file=sys.stderr, flush=True)
            command = [str(system_powershell()), "-NoLogo", "-NoProfile", "-NonInteractive",
                       "-ExecutionPolicy", "RemoteSigned", "-File", str(stage / "install.ps1")]
            if desktop:
                command.append("-Desktop")
            subprocess.run(command, cwd=stage, check=True)


def main():
    parser = argparse.ArgumentParser(description="Verify a Wobbegong test package or accept a signed revocation list.")
    parser.add_argument("artifact", type=Path, help="package, or a signed KRL for revocation enrollment or update")
    parser.add_argument("--manifest", type=Path, help="default: beside the package")
    parser.add_argument("--signature", type=Path, help="default: append .sig to the manifest or KRL path")
    parser.add_argument("--public-key", required=True, type=Path,
                        help="independently pinned publisher .pub file beside any enrolled revocation policy and list")
    parser.add_argument("--commit", help="expected full Git commit ID for package verification or installation")
    install = parser.add_mutually_exclusive_group()
    install.add_argument("--install-linux", action="store_true", help="install a verified Linux .tar.gz archive")
    install.add_argument("--install-linux-service", action="store_true",
                         help="install a verified Linux archive and enable its headless user service")
    install.add_argument("--install-router", nargs=2, metavar=("LISTEN", "PIN"),
                         help="install a verified Linux archive as a private pinned router")
    install.add_argument("--install-linux-native", action="store_true",
                         help="install a verified Debian or Arch Linux package with APT or pacman")
    install.add_argument("--install-native-profile", action="store_true",
                         help="install a verified Linux native profile tools archive")
    install.add_argument("--install-windows", action="store_true", help="install a verified Windows x64 ZIP")
    install.add_argument("--first-install-command", metavar="HTTPS_URL",
                         help="print a one-paste Linux desktop install for an approved private invitation")
    install.add_argument("--update-revocations", action="store_true",
                         help="verify a signed KRL and advance the enrolled revocation policy")
    install.add_argument("--enroll-revocations", action="store_true",
                         help="verify the first signed KRL and install an independently trusted revocation policy")
    parser.add_argument("--launch", action="store_true",
                        help="open the desktop app after a verified Linux or Windows install")
    parser.add_argument("--policy", type=Path, help="independently obtained initial policy for --enroll-revocations")
    parser.add_argument("--data-dir", type=Path,
                        help="absolute path to an existing vault for --install-linux-service")
    parser.add_argument("--review-packet", type=Path, help="verify the pinned source packet with this package and inventory")
    parser.add_argument("--review-snapshot", help="independently supplied source snapshot SHA-256")
    args = parser.parse_args()
    if args.launch and not (args.install_linux or args.install_windows or args.install_router):
        parser.error("--launch requires --install-linux, --install-windows or --install-router")
    review = args.review_packet is not None
    if review != (args.review_snapshot is not None):
        parser.error("--review-packet and --review-snapshot must be used together")
    if review and (sys.platform != "linux" or args.install_linux or args.install_linux_service
                   or args.install_router or args.install_linux_native or args.install_native_profile or args.install_windows
                   or args.first_install_command
                   or args.update_revocations
                   or args.enroll_revocations):
        parser.error("candidate review requires Linux and package verification mode")
    if args.data_dir is not None and (not args.install_linux_service or not args.data_dir.is_absolute()):
        parser.error("--data-dir requires --install-linux-service and an absolute path")
    if args.enroll_revocations != (args.policy is not None):
        parser.error("--enroll-revocations and --policy must be used together")
    if args.enroll_revocations or args.update_revocations:
        if args.commit is not None or args.manifest is not None:
            parser.error("revocation enrollment and update take a signed KRL instead of --commit or --manifest")
        signature = args.signature or args.artifact.with_name(args.artifact.name + ".sig")
        action = "enrollment" if args.enroll_revocations else "update"
        try:
            serial = update_revocations(args.artifact, signature, args.public_key, enrollment_policy=args.policy)
        except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as error:
            parser.exit(1, f"Revocation {action} failed: {error}\n")
        if args.enroll_revocations:
            print(f"Enrolled revocation policy and accepted signed revocation list version {serial}.")
        else:
            print(f"Accepted signed revocation list version {serial}.")
        return
    if args.commit is None:
        parser.error("--commit is required for package verification or installation")
    manifest = args.manifest or args.artifact.with_name(MANIFEST_NAME)
    signature = args.signature or manifest.with_name(manifest.name + ".sig")
    linux_install = args.install_linux or args.install_linux_service or args.install_router
    try:
        if args.first_install_command is not None:
            print(linux_first_install_command(args.artifact, manifest, signature, args.public_key,
                                              args.commit, args.first_install_command))
            return
        if linux_install:
            install_linux_package(args.artifact, manifest, signature, args.public_key, args.commit,
                                  user_service=args.install_linux_service, data_dir=args.data_dir,
                                  desktop=args.launch, router=args.install_router)
            return
        if args.install_linux_native:
            install_linux_native_package(args.artifact, manifest, signature, args.public_key, args.commit)
            return
        if args.install_native_profile:
            install_native_profile_package(args.artifact, manifest, signature, args.public_key, args.commit)
            return
        if args.install_windows:
            install_windows_package(args.artifact, manifest, signature, args.public_key, args.commit,
                                    desktop=args.launch)
            return
        if review:
            revision, package_sha, inventory_sha = verify_review_candidate(
                args.artifact, manifest, signature, args.public_key, args.commit,
                args.review_packet, args.review_snapshot,
            )
            print("SOURCE_COMMIT=" + revision)
            print("SNAPSHOT_SHA256=" + args.review_snapshot)
            print("PACKAGE_SHA256=" + package_sha)
            print("INVENTORY_SHA256=" + inventory_sha)
            print("REVIEW_STATUS=UNREVIEWED")
            return
        revision = verify_package(args.artifact, manifest, signature, args.public_key, args.commit)
    except (OSError, ValueError, EOFError, RecursionError, tarfile.TarError,
            zipfile.BadZipFile, subprocess.TimeoutExpired) as error:
        action = ("installation" if linux_install or args.install_linux_native or
                  args.install_native_profile or args.install_windows else "verification")
        parser.exit(1, f"Package {action} failed: {error}\n")
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"Verified installer exited with status {error.returncode}.\n")
    print(f"Verified {args.artifact.name} for {revision}")


if __name__ == "__main__":
    main()
