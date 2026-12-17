#!/usr/bin/env python3
"""Exercise an extracted native profile archive in an isolated Linux prefix."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile

from install_linux import NATIVE_PROFILE_PROGRAMS, NATIVE_UNIT_TEMPLATES


BASE_FILES = frozenset((
    "SHA256SUMS", "build.json", "install.sh", "INSTALL.md", "LICENSE_POLICY.md",
    "THIRD_PARTY_NOTICES.txt", *NATIVE_UNIT_TEMPLATES,
))
BIN_FILES = frozenset(f"bin/{name}" for name in NATIVE_PROFILE_PROGRAMS)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_package(package, commit):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Use the full lowercase source commit")
    machine = platform.machine().lower()
    architecture = "x86_64" if machine == "amd64" else machine
    expected_name = f"wobbegong-native-profile-private-{commit[:12]}-linux-{architecture}"
    if package.name != expected_name or package.is_symlink() or not package.is_dir():
        raise ValueError("Native archive root does not match this host and source commit")
    if (not (package / "bin").is_dir() or (package / "bin").is_symlink()
            or {item.name for item in package.iterdir()} != {"bin", *BASE_FILES}
            or {item.name for item in (package / "bin").iterdir()} != set(NATIVE_PROFILE_PROGRAMS)):
        raise ValueError("Native archive contains an unexpected or missing member")
    for name in BASE_FILES | BIN_FILES:
        path = package / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Native archive member is not a regular file: {name}")
    profile = json.loads((package / "build.json").read_text(encoding="utf-8"))
    expected_profile = {
        "source_commit": commit,
        "architecture": architecture,
        "experimental_remote": False,
        "embedded_source_commit": False,
        "native_profile_tools": True,
        "private_recovery_quic": True,
    }
    if any(profile.get(key) != value for key, value in expected_profile.items()):
        raise ValueError("Native archive build profile differs from the expected candidate")
    checksums = {}
    for line in (package / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        if not (match := re.fullmatch(r"([0-9a-f]{64})  (bin/[A-Za-z0-9-]+)", line)):
            raise ValueError("Native archive has a malformed payload checksum")
        digest, name = match.groups()
        if name not in BIN_FILES or name in checksums:
            raise ValueError("Native archive has an unexpected or duplicate payload checksum")
        checksums[name] = digest
    if set(checksums) != BIN_FILES:
        raise ValueError("Native archive lacks a payload checksum")
    for name, digest in checksums.items():
        if sha256(package / name) != digest:
            raise ValueError(f"Native archive payload checksum differs: {name}")
    receiver = (package / NATIVE_UNIT_TEMPLATES[0]).read_text(encoding="utf-8")
    retry = (package / NATIVE_UNIT_TEMPLATES[1]).read_text(encoding="utf-8")
    timer = (package / NATIVE_UNIT_TEMPLATES[2]).read_text(encoding="utf-8")
    default_program = "%h/.local/wobbegong-native-recovery/bin/wobbegong-device-recovery"
    if (default_program not in receiver or default_program not in retry
            or "wobbegong-revocation-retry@%i.service" not in timer):
        raise ValueError("Native archive service templates do not target the installed recovery tool")
    notices_text = (package / "THIRD_PARTY_NOTICES.txt").read_text(encoding="utf-8")
    if ("MPL-2.0 Source Availability Notice" not in notices_text
            or "pam-client2" not in notices_text
            or "Apache-2.0 Section 4(b) Modification Notice" not in notices_text
            or "vodozemac" not in notices_text):
        raise ValueError("Native archive THIRD_PARTY_NOTICES.txt is missing required MPL-2.0 or vodozemac notices")
    return checksums


def run_install_cycle(package, checksums):
    with tempfile.TemporaryDirectory(prefix="wbg-native-package-smoke-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir()
        prefix = root / "native-programs"
        vault = home / ".local/share/wobbegong/native-vault.marker"
        vault.parent.mkdir(parents=True)
        vault.write_text("preserve this separate vault\n", encoding="utf-8")
        env = {**os.environ, "HOME": str(home), "WBG_NATIVE_RECOVERY_PREFIX": str(prefix)}
        command = [str(package / "install.sh"), "--native-profile-tools"]

        def installed_programs_match():
            bin_dir = prefix / "bin"
            if ({item.name for item in prefix.iterdir()} != {"bin"}
                    or {item.name for item in bin_dir.iterdir()} != set(NATIVE_PROFILE_PROGRAMS)):
                raise ValueError("Native install did not create the exact eight-program layout")
            for name, digest in checksums.items():
                program = prefix / name
                if sha256(program) != digest or not os.access(program, os.X_OK):
                    raise ValueError(f"Installed native program differs from the archive: {name}")

        for _ in range(2):
            subprocess.run(command, cwd=package, env=env, check=True, timeout=90)
            installed_programs_match()
        subprocess.run([*command, "--uninstall"], cwd=package, env=env, check=True, timeout=30)
        if prefix.exists() or vault.read_text(encoding="utf-8") != "preserve this separate vault\n":
            raise ValueError("Native removal changed the program layout or separate vault")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path, help="extracted native archive root")
    parser.add_argument("--commit", required=True, help="full source commit")
    args = parser.parse_args()
    if platform.system() != "Linux":
        parser.error("native profile package smoke requires Linux")
    try:
        if args.package.is_symlink():
            raise ValueError("Native archive root must not be a symlink")
        package = args.package.resolve(strict=True)
        checksums = verify_package(package, args.commit)
        run_install_cycle(package, checksums)
    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Native profile package smoke failed: {error}\n")
    print(f"Native profile install, reinstall, and removal passed for {args.commit}")


if __name__ == "__main__":
    main()
