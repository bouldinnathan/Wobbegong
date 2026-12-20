#!/usr/bin/env python3
"""Stage signed APT and pacman feeds from an existing x86-64 Linux build."""

import argparse
from datetime import datetime, timezone
from email.utils import format_datetime
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

import arch
import debian
from build import BINARIES, write_archive
from native_layout import PACKAGE_DIR, PUBLIC, installed_files


REPOSITORY = "https://github.com/bouldinnathan/Wobbegong"
BUILD_HOME_PATH = re.compile(rb"/(?:home|Users)/[^/\x00\r\n]+/")


def gpg(fingerprint, *arguments):
    subprocess.run(["gpg", "--batch", "--local-user", fingerprint, *arguments], check=True)


def read_payload(archive, commit):
    prefix = f"wobbegong-secure-private-{commit[:12]}-linux-x86_64"
    with tarfile.open(archive, "r:gz") as package:
        def read(name):
            member = package.getmember(f"{prefix}/{name}")
            if not member.isfile():
                raise ValueError(f"Expected a regular file in the build archive: {name}")
            return package.extractfile(member).read()

        manifest = json.loads(read("build.json"))
        if manifest["source_commit"] != commit or manifest["architecture"] != "x86_64":
            raise ValueError("The supplied archive does not match the source commit and architecture")
        glibc = manifest["elf_glibc_minimum"]
        if tuple(map(int, glibc.split("."))) > (2, 39, 0):
            raise ValueError(f"The archive requires glibc {glibc}; Ubuntu 24.04 has glibc 2.39")
        payload = {f"bin/{name}": read(f"bin/{name}") for name in BINARIES}
        for name, binary in payload.items():
            if BUILD_HOME_PATH.search(binary):
                raise ValueError(f"{name} contains an absolute home path. Remap build paths before publishing.")
        return payload, manifest, read("THIRD_PARTY_NOTICES.txt")


def apt_feed(root, package, fingerprint):
    package_path = root / "pool/main/w/wobbegong" / package.name
    package_path.parent.mkdir(parents=True)
    shutil.copyfile(package, package_path)
    suite = root / "dists/stable"
    index = suite / "main/binary-amd64/Packages"
    index.parent.mkdir(parents=True)
    fields = subprocess.check_output(["dpkg-deb", "--field", package], text=True).rstrip()
    with package.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    fields += (
        f"\nFilename: {package_path.relative_to(root)}\nSize: {package.stat().st_size}\n"
        f"SHA256: {digest}\n\n"
    )
    index.write_text(fields)
    compressed = index.with_suffix(".gz")
    compressed.write_bytes(gzip.compress(fields.encode(), mtime=0))
    release = suite / "Release"
    release_fields = [
        "Origin: Wobbegong", "Label: Wobbegong", "Suite: stable", "Codename: stable",
        "Architectures: amd64", "Components: main", "Acquire-By-Hash: yes",
        f"Date: {format_datetime(datetime.now(timezone.utc), usegmt=True)}", "SHA256:",
    ]
    for path in (index, compressed):
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        release_fields.append(f" {digest} {len(data)} {path.relative_to(suite)}")
        by_hash = path.parent / "by-hash/SHA256" / digest
        by_hash.parent.mkdir(parents=True, exist_ok=True)
        by_hash.write_bytes(data)
    release.write_text("\n".join(release_fields) + "\n")
    gpg(fingerprint, "--clearsign", "--digest-algo", "SHA256", "--output", suite / "InRelease", release)


def arch_feed(root, package, fingerprint):
    root.mkdir(parents=True)
    package_path = root / package.name
    shutil.copyfile(package, package_path)
    signature = package_path.with_name(package_path.name + ".sig")
    gpg(fingerprint, "--detach-sign", "--output", signature, package_path)
    subprocess.run(
        ["repo-add", "--sign", "--key", fingerprint, "wobbegong.db.tar.gz", package_path.name],
        cwd=root, check=True,
    )
    # GitHub serves Git symlinks as link contents. Serve the database aliases as files.
    for path in root.iterdir():
        if path.is_symlink():
            data = path.resolve(strict=True).read_bytes()
            path.unlink()
            path.write_bytes(data)
    return signature


def stage(args, stage_dir):
    installer = (PACKAGE_DIR / "install-release.sh").read_text()
    if f"publisher='{args.signing_key}'" not in installer.splitlines():
        raise SystemExit("The Linux installer must pin the package signing key before publication")
    payload, manifest, notices = read_payload(args.archive, args.commit)
    license_text = args.license_file.read_bytes()
    manifest["release_version"] = args.version
    manifest["package_release"] = args.package_release
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    glibc = manifest["elf_glibc_minimum"]
    epoch = int(datetime.now(timezone.utc).timestamp())
    release = stage_dir / "release"
    release.mkdir()
    feed = stage_dir / "feed"
    package_version = f"{args.version}-{args.package_release}"
    deb = release / f"{PUBLIC.name}_{package_version}_amd64.deb"
    pac = release / f"{PUBLIC.name}-{package_version}-x86_64.pkg.tar.zst"
    with tempfile.TemporaryDirectory(dir=stage_dir) as directory:
        work = Path(directory)
        debian.write_package(
            work / deb.name, payload, manifest_bytes, license_text, package_version, epoch, notices,
            profile=PUBLIC, minimum_glibc=glibc,
        )
        files = installed_files(
            payload, manifest_bytes, license_text, notices, profile=PUBLIC, family="arch",
        )
        archive = work / "wobbegong-payload.tar.gz"
        write_archive(archive, "wobbegong-payload", files, False)
        arch.write_package(
            work / pac.name, archive, args.version, epoch, work, glibc, profile=PUBLIC,
            package_release=args.package_release, build_root=args.arch_build_root,
        )
        shutil.move(work / deb.name, deb)
        shutil.move(work / pac.name, pac)
    apt_feed(feed / "apt", deb, args.signing_key)
    signature = arch_feed(feed / "arch/x86_64", pac, args.signing_key)
    shutil.copyfile(signature, release / signature.name)
    gpg(args.signing_key, "--output", feed / "wobbegong.gpg", "--export", args.signing_key)
    shutil.copyfile(feed / "wobbegong.gpg", release / "wobbegong.gpg")
    bootstrap = release / "install-linux.sh"
    bootstrap.write_text(installer)
    commit_file = release / "build.json"
    commit_file.write_bytes(manifest_bytes)
    shutil.copyfile(args.sbom, release / args.sbom.name)
    shutil.copyfile(args.license_file, release / "LICENSE.txt")
    write_install_instructions(stage_dir, args.version, bootstrap, package_version)


def write_install_instructions(stage_dir, version, bootstrap, package_version):
    url = f"{REPOSITORY}/releases/download/v{version}/{bootstrap.name}"
    digest = hashlib.sha256(bootstrap.read_bytes()).hexdigest()
    download_line = (
        '(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || '
        '{ echo "Install $tool first, then retry." >&2; exit 1; }; done; '
        'wbg_install=$(mktemp) && trap \'rm -f "$wbg_install"\' EXIT && '
        f"curl --proto '=https' --tlsv1.2 -fsSL {url} -o \"$wbg_install\" && "
        f'printf "%s  %s\\n" {digest} "$wbg_install" | sha256sum -c - && sh "$wbg_install"'
    )
    readme = (PACKAGE_DIR / "RELEASE_README.md.in").read_text()
    for mode in ("desktop", "headless", "router"):
        readme = readme.replace(f"@INSTALL_{mode.upper()}@", f"{download_line} --{mode})")
    readme = readme.replace(
        "@INSTALL_PORTABLE@",
        f'{download_line} --portable {package_version} && "$HOME/Wobbegong-portable/current/start")',
    )
    (stage_dir / "README.md").write_text(readme)
    (stage_dir / "install-command.txt").write_text(f"{download_line} --desktop)\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--license-file", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--package-release", type=int, default=1)
    parser.add_argument("--arch-build-root", type=Path, required=True, help="Clean Arch root with makepkg and fakeroot")
    parser.add_argument("--signing-key", required=True, help="Full OpenPGP release key fingerprint")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}", args.version):
        parser.error("--version must be a stable major.minor.patch release number")
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("--commit must be the full source commit ID")
    if not re.fullmatch(r"[A-F0-9]{40}", args.signing_key):
        parser.error("--signing-key must be a full uppercase OpenPGP fingerprint")
    if args.package_release < 1:
        parser.error("--package-release must be positive")
    args.arch_build_root = args.arch_build_root.resolve()
    if (args.arch_build_root == Path("/") or shutil.which("bwrap") is None
            or not all((args.arch_build_root / item).exists()
                       for item in ("usr/bin/makepkg", "usr/bin/fakeroot", "build", "out"))):
        parser.error("--arch-build-root requires bubblewrap and a separate Arch root with makepkg, fakeroot, /build and /out")
    if args.output_dir.exists():
        parser.error("--output-dir must be new")
    args.output_dir.parent.mkdir(parents=True, exist_ok=True)
    debian.check_tools()
    with tempfile.TemporaryDirectory(dir=args.output_dir.parent) as directory:
        work = Path(directory) / "output"
        work.mkdir()
        stage(args, work)
        work.rename(args.output_dir)


if __name__ == "__main__":
    main()
