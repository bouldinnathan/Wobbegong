#!/usr/bin/env python3
"""Stage signed Linux feeds, renew update notices or pause distribution."""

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
import sys
import tarfile
import tempfile

import arch
import debian
from build import git, write_archive
from native_layout import PACKAGE_DIR, PUBLIC, installed_files
from release_inventory import PACKAGE_VERSION as PORTABLE_VERSION, check_public_layout, read_build
from release_record import verify_record, write_record


REPOSITORY = "https://github.com/bouldinnathan/Wobbegong"
PORTABLE_PACKAGE = re.compile(rf"wobbegong-({PORTABLE_VERSION.pattern})-x86_64\.pkg\.tar\.zst")


def gpg(fingerprint, *arguments):
    subprocess.run(["gpg", "--batch", "--local-user", fingerprint, *arguments], check=True)


def check_signer(installer, fingerprint, preview):
    pins = re.findall(r"^publisher='([A-F0-9]{40})'$", installer, re.MULTILINE)
    if len(pins) != 1:
        raise SystemExit("The Linux installer must pin exactly one stable publisher")
    if not preview:
        if fingerprint != pins[0]:
            raise SystemExit("The Linux installer must pin the package signing key before publication")
        return
    if fingerprint == pins[0]:
        raise SystemExit("Preview requires a separate signing key")
    # A subkey of the stable signer also has a distinct fingerprint.
    listing = subprocess.check_output(
        ["gpg", "--batch", "--with-colons", "--fingerprint", "--list-keys", fingerprint],
        text=True,
    )
    primary = next((row.split(":")[9] for row in listing.splitlines() if row.startswith("fpr:")), None)
    if primary != fingerprint:
        raise SystemExit("Use the full primary fingerprint of a dedicated preview key")


def sign_file(path, fingerprint):
    signature = path.with_name(path.name + ".sig")
    gpg(fingerprint, "--no-armor", "--detach-sign", "--output", signature, path)
    return signature


def portable_package(package):
    match = PORTABLE_PACKAGE.fullmatch(package.name)
    if not match or package.is_symlink() or not package.is_file():
        raise ValueError("Expected a regular, versioned x86-64 Wobbegong package")
    size = package.stat().st_size
    if not 1 <= size <= 134217728:
        raise ValueError("Portable package must be between 1 byte and 128 MiB")
    return match[1], size


def _index_bytes(metadata):
    return (json.dumps(metadata, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _write_index(folder, channel, fingerprint, epoch, fields):
    if channel not in ("stable", "preview"):
        raise ValueError("Invalid update channel")
    metadata = {
        **fields, "channel": channel, "architecture": "x86_64",
        "issued_at": epoch, "expires_at": epoch + 30 * 86400,
    }
    folder.mkdir(parents=True, exist_ok=True)
    index = folder / "index.json"
    with index.open("xb") as output:
        output.write(_index_bytes(metadata))
    sign_file(index, fingerprint)


def portable_index(folder, package, channel, fingerprint, epoch, previous=None, *, renew=False):
    """Sign only the selector for the exact package already staged for this channel."""
    version, size = portable_package(package)
    with package.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    fields = {
        "schema": "wobbegong-portable-v1", "version": version, "sha256": digest, "size": size,
    }
    if previous:
        if "through" in previous:
            fields["through"] = previous["through"]
        if renew:
            if fields != previous:
                raise SystemExit("Renew only the exact package in the last signed portable offer")
        elif version_parts(version) <= version_parts(previous.get("version") or previous["through"]):
            raise SystemExit("Choose a higher portable revision, or renew the existing offer")
    elif renew:
        raise SystemExit("Renewal requires a previous portable offer")
    _write_index(folder, channel, fingerprint, epoch, fields)


def portable_pause(folder, version, channel, fingerprint, epoch):
    """Sign a bounded pause through the specified revision without staging a package."""
    if not isinstance(version, str) or not PORTABLE_VERSION.fullmatch(version):
        raise ValueError("Expected a portable version with a positive revision, e.g. 0.1.4-1")
    _write_index(folder, channel, fingerprint, epoch, {
        "schema": "wobbegong-portable-pause-v1", "through": version,
    })


def verify_signature(path, signature, fingerprint):
    result = subprocess.run([
        "gpg", "--no-options", "--batch", "--no-auto-key-retrieve", "--status-fd", "1",
        "--verify", "--", signature, path,
    ], capture_output=True)
    records = [line.split() for line in result.stdout.splitlines() if line.startswith(b"[GNUPG:] ")]
    signers = [row[11] if len(row) == 12 else None for row in records if row[1] == b"VALIDSIG"]
    if result.returncode or signers != [fingerprint.encode()] or any(
        row[1] in {b"EXPKEYSIG", b"EXPSIG", b"REVKEYSIG", b"BADSIG", b"ERRSIG"} for row in records
    ):
        raise SystemExit("The signature must verify under this channel's primary key")


def version_parts(version):
    if not isinstance(version, str) or not PORTABLE_VERSION.fullmatch(version):
        raise SystemExit("Invalid package version or revision")
    return tuple(map(int, re.split("[.-]", version)))


def read_notice(source, fingerprint, epoch, kind, channel):
    """Authenticate a local snapshot. Expiry ends freshness, not withdrawal history."""
    with tempfile.TemporaryDirectory() as directory:
        index = Path(directory) / "index.json"
        for suffix, maximum in (("", 2048), (".sig", 65536)):
            path = source.with_name(source.name + suffix)
            if path.is_symlink() or not path.is_file():
                raise SystemExit(f"Expected a regular {kind} index and its adjacent .sig file")
            with path.open("rb") as stream:
                data = stream.read(maximum + 1)
            if not 0 < len(data) <= maximum:
                raise SystemExit(f"Invalid {kind} index or signature size")
            (index.parent / (index.name + suffix)).write_bytes(data)
        verify_signature(index, index.with_suffix(".json.sig"), fingerprint)
        raw = index.read_bytes()
    try:
        notice = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise SystemExit(f"Invalid {kind} update notice") from error
    # Only accept the canonical form emitted above, including unique keys.
    if not isinstance(notice, dict) or raw != _index_bytes(notice):
        raise SystemExit(f"Expected a canonical {kind} update notice")
    paused = notice.get("schema") == f"wobbegong-{kind}-pause-v1"
    common = {"architecture", "channel", "issued_at", "expires_at"}
    fields = {"schema"}
    if paused or kind == "native" or "through" in notice:
        fields.add("through")
    if not paused:
        fields.add("version")
        if kind == "portable":
            fields.update({"size", "sha256"})
    issued, expires = notice.get("issued_at"), notice.get("expires_at")
    if (set(notice) != common | fields or (not paused and notice["schema"] != f"wobbegong-{kind}-v1")
            or notice["channel"] != channel or notice["architecture"] != "x86_64"
            or type(issued) is not int or type(expires) is not int
            or not 0 <= issued <= epoch or not issued < expires <= issued + 31 * 86400):
        raise SystemExit(f"Invalid {kind} {channel} notice or signing clock")
    floor = notice.get("through")
    if paused or (kind == "portable" and "through" in notice):
        withdrawn = version_parts(floor)
    else:
        withdrawn = version_parts(floor) if floor is not None else ()
    if not paused:
        if version_parts(notice["version"]) <= withdrawn:
            raise SystemExit(f"The {kind} offer falls within the withdrawn range")
        if kind == "portable" and (type(notice["size"]) is not int or not 0 < notice["size"] <= 134217728
                                   or not isinstance(notice["sha256"], str)
                                   or not re.fullmatch("[0-9a-f]{64}", notice["sha256"])):
            raise SystemExit("Invalid portable package size or digest")
    return {field: notice[field] for field in fields}


def read_native_index(source, fingerprint, epoch):
    return read_notice(source, fingerprint, epoch, "native", "stable")


def native_offer(version, previous):
    last = previous.get("version") or previous.get("through")
    if version_parts(version) <= (version_parts(last) if last else ()):
        raise SystemExit("Choose a higher native version and revision, or renew the existing notice")
    return {"schema": "wobbegong-native-v1", "version": version, "through": previous.get("through")}


def renew_index(args, stage_dir, previous):
    source = args.renew_portable_index
    portable_package(source)
    signature = source.with_name(source.name + ".sig")
    if signature.is_symlink() or not signature.is_file() or not 1 <= signature.stat().st_size <= 65536:
        raise SystemExit("Expected the original detached package signature beside the package")
    channel = "preview" if args.portable_preview else "stable"
    with tempfile.TemporaryDirectory(dir=stage_dir) as directory:
        # Hash the exact same private snapshot that GnuPG verified.
        package = Path(directory) / source.name
        shutil.copyfile(source, package)
        verify_signature(package, signature, args.signing_key)
        portable_index(stage_dir / "feed/portable" / channel, package, channel,
                       args.signing_key, int(datetime.now(timezone.utc).timestamp()), previous, renew=True)


def apt_feed(root, package, fingerprint):
    package_path = root / "pool/main/w/wobbegong" / package.name
    package_path.parent.mkdir(parents=True)
    shutil.copyfile(package, package_path)
    fields = subprocess.check_output(["dpkg-deb", "--field", package], text=True).rstrip()
    with package.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    fields += (
        f"\nFilename: {package_path.relative_to(root)}\nSize: {package.stat().st_size}\n"
        f"SHA256: {digest}\n\n"
    )
    write_apt_index(root, fields, fingerprint)


def write_apt_index(root, fields, fingerprint):
    suite = root / "dists/stable"
    index = suite / "main/binary-amd64/Packages"
    index.parent.mkdir(parents=True)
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
    signature = sign_file(package_path, fingerprint)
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


def pause_stable(feed, version, fingerprint, epoch, previous=None):
    """Withdraw all native offers and set the stable portable version floor."""
    if previous:
        last = previous.get("version") or previous["through"]
        if version_parts(version) < version_parts(last):
            raise SystemExit("The pause must cover the previous native offer or withdrawal")
    portable_pause(feed / "portable/stable", version, "stable", fingerprint, epoch)
    _write_index(feed / "native/stable", "stable", fingerprint, epoch, {
        "schema": "wobbegong-native-pause-v1", "through": version,
    })
    write_apt_index(feed / "apt", "", fingerprint)
    root = feed / "arch/x86_64"
    root.mkdir(parents=True)
    for name in ("wobbegong.db", "wobbegong.files"):
        # Pacman needs valid signed archives, even when there are no entries.
        # Publish regular copies of the aliases just as in arch_feed().
        archive = root / (name + ".tar.gz")
        with tarfile.open(archive, "w:gz"):
            pass
        signature = sign_file(archive, fingerprint)
        shutil.copyfile(archive, root / name)
        shutil.copyfile(signature, root / (name + ".sig"))


def stage(args, stage_dir):
    installer = (PACKAGE_DIR / "install-release.sh").read_text()
    if args.portable_preview and (args.pause_stable_through is not None or args.renew_native_index):
        raise SystemExit("Native stable notices cannot be combined with --portable-preview")
    check_signer(installer, args.signing_key, args.portable_preview)
    now = int(datetime.now(timezone.utc).timestamp())
    if args.renew_native_index:
        fields = read_native_index(args.renew_native_index, args.signing_key, now)
        _write_index(stage_dir / "feed/native/stable", "stable", args.signing_key, now, fields)
        return
    previous = (read_native_index(args.previous_native_index, args.signing_key, now)
                if args.previous_native_index else {})
    channel = "preview" if args.portable_preview else "stable"
    portable = (read_notice(args.previous_portable_index, args.signing_key, now, "portable", channel)
                if args.previous_portable_index else {})
    pause = args.pause_stable_through or args.pause_portable_through
    if pause and portable:
        last = portable.get("version") or portable["through"]
        if version_parts(pause) < version_parts(last):
            raise SystemExit("The pause must cover the previous portable offer or withdrawal")
    if args.pause_stable_through is not None:
        pause_stable(stage_dir / "feed", args.pause_stable_through, args.signing_key, now, previous)
        return
    if args.renew_portable_index:
        renew_index(args, stage_dir, portable)
        return
    if args.pause_portable_through is not None:
        portable_pause(stage_dir / "feed/portable" / channel, args.pause_portable_through,
                       channel, args.signing_key, now)
        return
    package_version = f"{args.version}-{args.package_release}"
    if not args.portable_preview:
        offer = native_offer(package_version, previous)
    check_public_layout(args.commit, PACKAGE_DIR)
    build = read_build(args.archive, args.sbom, args.commit, package_version)
    for warning in build.notice_warnings:
        print(f"Review before publication: {warning}", file=sys.stderr)
    payload, manifest, notices = build.payload, dict(build.manifest), build.notices
    license_text = args.license_file.read_bytes()
    manifest["release_version"] = args.version
    manifest["package_release"] = args.package_release
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    glibc = manifest["elf_glibc_minimum"]
    # Reassemble the same package with the source timestamp. Channel metadata
    # still needs a fresh publication time and a bounded validity period.
    revision, timestamp = git("--no-replace-objects", "show", "-s", "--format=%H %ct", args.commit).split()
    if revision != args.commit or int(timestamp) <= 0:
        raise ValueError("Expected the original source commit and timestamp in the local checkout")
    epoch = int(timestamp)
    feed = stage_dir / "feed"
    release = feed / "portable/preview" if args.portable_preview else stage_dir / "release"
    release.mkdir(parents=True)
    deb = release / f"{PUBLIC.name}_{package_version}_amd64.deb"
    pac = release / f"{PUBLIC.name}-{package_version}-x86_64.pkg.tar.zst"
    with tempfile.TemporaryDirectory(dir=stage_dir) as directory:
        work = Path(directory)
        if not args.portable_preview:
            debian.write_package(
                work / deb.name, payload, manifest_bytes, license_text, package_version, epoch, notices,
                profile=PUBLIC, minimum_glibc=glibc,
            )
            shutil.move(work / deb.name, deb)
        files = installed_files(
            payload, manifest_bytes, license_text, notices, profile=PUBLIC, family="arch",
        )
        archive = work / "wobbegong-payload.tar.gz"
        write_archive(archive, "wobbegong-payload", files, False)
        arch.write_package(
            work / pac.name, archive, args.version, epoch, work, glibc, profile=PUBLIC,
            package_release=args.package_release, build_root=args.arch_build_root,
        )
        shutil.move(work / pac.name, pac)
    published = int(datetime.now(timezone.utc).timestamp())
    if args.portable_preview:
        sign_file(pac, args.signing_key)
        gpg(args.signing_key, "--no-armor", "--output", release / "wobbegong.gpg",
            "--export", args.signing_key)
        portable_index(release, pac, "preview", args.signing_key, published, portable)
        return
    apt_feed(feed / "apt", deb, args.signing_key)
    signature = arch_feed(feed / "arch/x86_64", pac, args.signing_key)
    portable_index(feed / "portable/stable", feed / "arch/x86_64" / pac.name,
                   "stable", args.signing_key, published, portable)
    _write_index(feed / "native/stable", "stable", args.signing_key, published, offer)
    shutil.copyfile(signature, release / signature.name)
    gpg(args.signing_key, "--output", feed / "wobbegong.gpg", "--export", args.signing_key)
    shutil.copyfile(feed / "wobbegong.gpg", release / "wobbegong.gpg")
    bootstrap = release / "install-linux.sh"
    bootstrap.write_text(installer)
    commit_file = release / "build.json"
    commit_file.write_bytes(manifest_bytes)
    (release / (build.archive_identity["name"] + ".cdx.json")).write_bytes(build.sbom_bytes)
    (release / "LICENSE.txt").write_bytes(license_text)
    record = write_record(release, commit=args.commit, package_version=package_version,
                          epoch=epoch, archive=build.archive_identity, scope=build.scope)
    sign_file(record, args.signing_key)
    verify_record(release, fingerprint=args.signing_key, package_version=package_version,
                  commit=args.commit)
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
    readme = readme.replace("@UPDATE_ONLY@", f"{download_line} --update-only)")
    readme = readme.replace(
        "@INSTALL_PORTABLE@",
        f'{download_line} --portable {package_version} && "$HOME/Wobbegong-portable/current/start")',
    )
    (stage_dir / "README.md").write_text(readme)
    (stage_dir / "install-command.txt").write_text(f"{download_line} --desktop)\n")


def check_build_args(parser, args):
    if not all((args.archive, args.sbom, args.license_file, args.commit, args.version, args.arch_build_root)):
        parser.error("Building requires --archive, --sbom, --license-file, --commit, --version and --arch-build-root")
    if args.package_release is None:
        args.package_release = 1
    if not PORTABLE_VERSION.fullmatch(f"{args.version}-{args.package_release}"):
        parser.error("Use major.minor.patch and a positive --package-release, at most six digits per part")
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("--commit must be the full source commit ID")
    args.arch_build_root = args.arch_build_root.resolve()
    if (args.arch_build_root == Path("/") or shutil.which("bwrap") is None
            or not all((args.arch_build_root / item).exists()
                       for item in ("usr/bin/makepkg", "usr/bin/fakeroot", "build", "out"))):
        parser.error("--arch-build-root requires bubblewrap and a separate Arch root with makepkg, fakeroot, /build and /out")
    if not args.portable_preview:
        debian.check_tools()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--sbom", type=Path)
    parser.add_argument("--license-file", type=Path)
    parser.add_argument("--commit")
    parser.add_argument("--version")
    parser.add_argument("--package-release", type=int)
    parser.add_argument("--arch-build-root", type=Path, help="Clean Arch root with makepkg and fakeroot")
    parser.add_argument("--signing-key", required=True, help="Full OpenPGP release key fingerprint")
    parser.add_argument("--portable-preview", action="store_true",
                        help="Stage only the portable preview feed with a dedicated preview key")
    history = parser.add_mutually_exclusive_group()
    history.add_argument("--previous-native-index", type=Path, metavar="INDEX",
                         help="Carry forward the latest authenticated native notice and withdrawal history")
    history.add_argument("--initial-native-notice", action="store_true",
                         help="Start native notices only if no previous native notice has been issued")
    portable_history = parser.add_mutually_exclusive_group()
    portable_history.add_argument("--previous-portable-index", type=Path, metavar="INDEX",
                                  help="Latest signed portable notice for this channel, including pauses")
    portable_history.add_argument("--initial-portable-notice", action="store_true",
                                  help="Only for the first portable notice on this channel")
    metadata = parser.add_mutually_exclusive_group()
    metadata.add_argument("--renew-native-index", type=Path, metavar="INDEX",
                          help="Reissue only a verified native stable notice with fresh dates")
    metadata.add_argument("--renew-portable-index", type=Path, metavar="EXISTING_PACKAGE",
                          help="Verify a signed package and stage only fresh metadata for its channel")
    metadata.add_argument("--pause-portable-through", metavar="VERSION-REVISION",
                          help="Stage only a signed 30-day channel pause through this revision")
    metadata.add_argument("--pause-stable-through", metavar="VERSION-REVISION",
                          help="Withdraw all APT and pacman offers and pause stable portable through this revision")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-F0-9]{40}", args.signing_key):
        parser.error("--signing-key must be a full uppercase OpenPGP fingerprint")
    if args.output_dir.exists() or args.output_dir.is_symlink():
        parser.error("--output-dir must be new")
    stable_pause = args.pause_stable_through is not None
    pause = args.pause_stable_through if stable_pause else args.pause_portable_through
    native_change = not (args.portable_preview or args.renew_native_index or args.renew_portable_index
                         or args.pause_portable_through is not None)
    has_history = args.initial_native_notice or args.previous_native_index is not None
    if native_change and not has_history:
        parser.error("Specify --previous-native-index INDEX or, for first publication only, --initial-native-notice")
    if not native_change and has_history:
        parser.error("Supply native history only with a stable build or --pause-stable-through")
    portable_history_supplied = args.initial_portable_notice or args.previous_portable_index is not None
    if args.renew_native_index and portable_history_supplied:
        parser.error("Do not supply portable history for a system-only renewal")
    if args.renew_portable_index and not args.previous_portable_index:
        parser.error("Portable renewal requires --previous-portable-index INDEX")
    if not args.renew_native_index and not portable_history_supplied:
        parser.error("Specify --previous-portable-index INDEX or, for first publication only, --initial-portable-notice")
    if args.renew_native_index or args.renew_portable_index or pause is not None:
        option = "--pause-stable-through" if stable_pause else "--pause-portable-through"
        if args.renew_portable_index:
            option = "--renew-portable-index"
        if args.renew_native_index:
            option = "--renew-native-index"
        if any(x is not None for x in (args.archive, args.sbom, args.license_file, args.commit,
                                       args.version, args.package_release, args.arch_build_root)):
            parser.error(f"{option} cannot be combined with build inputs")
        if pause is not None and not PORTABLE_VERSION.fullmatch(pause):
            parser.error(f"{option} requires major.minor.patch-revision, e.g. 0.1.4-1")
    else:
        check_build_args(parser, args)
    args.output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output_dir.parent) as directory:
        work = Path(directory) / "output"
        work.mkdir()
        stage(args, work)
        work.rename(args.output_dir)


if __name__ == "__main__":
    main()
