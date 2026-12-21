"""Verify a complete stable Linux download against an independently trusted release identity."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from release_inventory import MAX_INVENTORY_BYTES, PACKAGE_VERSION, check_release_metadata


def file_identity(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing regular release file: {path.name}")
    with path.open("rb") as source:
        size = os.fstat(source.fileno()).st_size
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        return {"name": path.name, "size": size, "sha256": digest}


def _record(folder, *, commit, package_version, epoch, archive, scope, signed):
    if (not re.fullmatch(r"[0-9a-f]{40}", commit)
            or not PACKAGE_VERSION.fullmatch(package_version)
            or type(epoch) is not int or epoch <= 0 or not isinstance(scope, str) or not scope):
        raise ValueError("Invalid release metadata")
    name = f"wobbegong-secure-private-{commit[:12]}-linux-x86_64.tar.gz"
    if (not isinstance(archive, dict) or set(archive) != {"name", "size", "sha256"}
            or archive["name"] != name or type(archive["size"]) is not int or archive["size"] <= 0
            or not isinstance(archive["sha256"], str) or not re.fullmatch("[a-f0-9]{64}", archive["sha256"])):
        raise ValueError("Invalid input archive identity")
    pac = f"wobbegong-{package_version}-x86_64.pkg.tar.zst"
    assets = {"install-linux.sh", "build.json", "LICENSE.txt", "wobbegong.gpg",
              f"wobbegong_{package_version}_amd64.deb", pac, pac + ".sig", name + ".cdx.json"}
    expected = assets | ({"release.json", "release.json.sig"} if signed else set())
    if {path.name for path in folder.iterdir()} != expected:
        raise ValueError("The release folder must contain exactly the expected files")
    # Bind the release label to the same bytes we hash. Downloaded records
    # can be verified without the original source checkout or running a binary.
    metadata = {
        "build.json": _read_small(folder / "build.json", 65536),
        name + ".cdx.json": _read_small(folder / (name + ".cdx.json"), MAX_INVENTORY_BYTES),
    }
    check_release_metadata(metadata["build.json"], metadata[name + ".cdx.json"], commit, package_version)
    identities = []
    for asset in sorted(assets):
        if asset in metadata:
            raw = metadata[asset]
            identities.append({"name": asset, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        else:
            identities.append(file_identity(folder / asset))
    data = {
        "format": "wobbegong-linux-release-v1",
        "channel": "stable",
        "source_commit": commit,
        "package_version": package_version,
        "source_date_epoch": epoch,
        "input_archive": archive,
        "inventory": {"scope": scope, "aggregate": "incomplete"},
        "assets": identities,
    }
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def write_record(folder, *, commit, package_version, epoch, archive, scope):
    data = _record(folder, commit=commit, package_version=package_version, epoch=epoch,
                   archive=archive, scope=scope, signed=False)
    path = folder / "release.json"
    with path.open("xb") as output:
        output.write(data)
    return path


def _read_small(path, maximum):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing regular release file: {path.name}")
    with path.open("rb") as source:
        data = source.read(maximum + 1)
    if not 0 < len(data) <= maximum:
        raise ValueError(f"Invalid size for {path.name}")
    return data


def verify_record(folder, *, fingerprint, package_version, commit, rebuilt_archive=None):
    if not re.fullmatch("[A-F0-9]{40}", fingerprint):
        raise ValueError("Expected the full uppercase publisher fingerprint")
    data = _read_small(folder / "release.json", 65536)
    # Keep the caller's keyring untouched. Verify a snapshot of the same
    # record we parse, and require the primary fingerprint even for subkeys.
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        keyring = home / "publisher.gpg"
        keyring.write_bytes(_read_small(folder / "wobbegong.gpg", 1024 * 1024))
        signature = home / "release.sig"
        signature.write_bytes(_read_small(folder / "release.json.sig", 65536))
        result = subprocess.run([
            "gpg", "--no-options", "--homedir", home, "--batch", "--no-auto-key-retrieve",
            "--no-default-keyring", "--keyring", keyring, "--status-fd", "1",
            "--verify", "--", signature, "-",
        ], input=data, capture_output=True)
    rows = [line.split() for line in result.stdout.splitlines() if line.startswith(b"[GNUPG:] ")]
    signers = [row[11] if len(row) == 12 else None for row in rows if row[1] == b"VALIDSIG"]
    if result.returncode or signers != [fingerprint.encode()] or any(
        row[1] in {b"EXPKEYSIG", b"EXPSIG", b"REVKEYSIG", b"BADSIG", b"ERRSIG"} for row in rows
    ):
        raise ValueError("Release signature did not verify with the expected publisher")
    record = json.loads(data)
    try:
        expected = _record(folder, commit=commit, package_version=package_version, signed=True,
                           epoch=record["source_date_epoch"], archive=record["input_archive"],
                           scope=record["inventory"]["scope"])
    except (TypeError, KeyError) as error:
        raise ValueError("Invalid release record") from error
    if data != expected:
        raise ValueError("The signed release does not match the requested build and downloaded files")
    if rebuilt_archive is not None:
        # Compare with the authenticated snapshot. Never execute the rebuilt
        # programs or look up their hashes in the rebuild's own inventory.
        if file_identity(rebuilt_archive) != record["input_archive"]:
            raise ValueError("Rebuilt archive differs from the signed input archive")
        inventory = rebuilt_archive.with_name(rebuilt_archive.name + ".cdx.json")
        if file_identity(inventory) not in record["assets"]:
            raise ValueError("Rebuilt dependency inventory differs from the signed inventory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--package-version", required=True, help="Version with package revision, e.g. 0.1.5-1")
    parser.add_argument("--fingerprint", required=True, help="Trusted publisher, obtained separately")
    parser.add_argument("--rebuilt-archive", type=Path,
                        help="Also compare a separate Linux archive and its adjacent .cdx.json")
    args = parser.parse_args()
    try:
        verify_record(**vars(args))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print("Verified the publisher, release identity and all eight Linux assets.")
    if args.rebuilt_archive is not None:
        print("The rebuilt archive and dependency inventory match the signed record byte for byte.")


if __name__ == "__main__":
    main()
