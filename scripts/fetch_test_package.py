#!/usr/bin/env python3
"""Download one approved Wobbegong test package and stage it after verification."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading

from package_manifest import (
    MANIFEST_NAME, MAX_INSTALL_ARCHIVE_BYTES, MAX_INVENTORY_BYTES, MAX_KEY_OR_SIGNATURE_BYTES,
    MAX_MANIFEST_BYTES, PACKAGE_SUFFIXES,
    commit_id, describe_artifact, read_verified_manifest, signed_artifact_entry,
)
from package_sbom import sbom_path


REPOSITORY = "github.com/bouldinnathan/Wobbegong"
SIGNATURE_NAME = MANIFEST_NAME + ".sig"
DOWNLOAD_TIMEOUT = 120
DOWNLOAD_CHUNK = 1024 * 1024


def download_asset(gh, tag, path, limit):
    command = [gh, "release", "download", tag, "--repo", REPOSITORY,
               "--pattern", path.name, "--output", "-"]
    env = {**os.environ, "GH_PROMPT_DISABLED": "1"}
    with (path.open("xb") as output,
          subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process):
        expired = threading.Event()

        def expire():
            expired.set()
            process.kill()

        timer = threading.Timer(DOWNLOAD_TIMEOUT, expire)
        timer.daemon = True
        timer.start()
        try:
            remaining = limit
            while block := process.stdout.read(min(remaining + 1, DOWNLOAD_CHUNK)):
                remaining -= len(block)
                if remaining < 0:
                    raise ValueError(f"{path.name} exceeds its download size limit")
                output.write(block)
            return_code = process.wait()
            if expired.is_set():
                raise ValueError(f"download of {path.name} timed out")
            if return_code:
                raise ValueError(f"GitHub download failed for {path.name}; check access and the approved tag")
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
            timer.join()


def fetch_package(tag, name, expected_commit, public_key, output):
    revision = commit_id(expected_commit)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}", tag):
        raise ValueError("supply the exact approved GitHub release tag")
    if not re.fullmatch(r"wobbegong-[A-Za-z0-9._+~-]{1,180}", name) or not name.endswith(PACKAGE_SUFFIXES):
        raise ValueError("supply the exact Wobbegong package filename")
    if output.exists() or output.is_symlink():
        raise ValueError("--output-dir must name a new directory")
    gh = shutil.which("gh")
    if gh is None:
        raise ValueError("the authenticated GitHub CLI (gh) is required")

    with tempfile.TemporaryDirectory(prefix=".wbg-package-fetch-", dir=output.parent) as directory:
        stage = Path(directory)
        manifest = stage / MANIFEST_NAME
        signature = stage / SIGNATURE_NAME
        download_asset(gh, tag, manifest, MAX_MANIFEST_BYTES)
        download_asset(gh, tag, signature, MAX_KEY_OR_SIGNATURE_BYTES)
        document = read_verified_manifest(manifest, signature, public_key, revision)

        package = stage / name
        inventory = sbom_path(package)
        assets = [
            (path, signed_artifact_entry(document, path.name), maximum)
            for path, maximum in ((package, MAX_INSTALL_ARCHIVE_BYTES), (inventory, MAX_INVENTORY_BYTES))
        ]
        if any(not 0 < entry["size_bytes"] <= maximum for _, entry, maximum in assets):
            raise ValueError("signed package or inventory is empty or exceeds its download size limit")
        for path, entry, _ in assets:
            download_asset(gh, tag, path, entry["size_bytes"])
            if describe_artifact(path, expected_size=entry["size_bytes"]) != entry:
                raise ValueError(f"{path.name} checksum differs from the signed manifest")

        output.mkdir(mode=0o700)
        published = []
        try:
            # Publish the manifest last so a partial copy cannot pass the installer.
            for path in (package, inventory, signature, manifest):
                destination = output / path.name
                path.rename(destination)
                published.append(destination)
        except OSError:
            for path in published:
                path.unlink()
            output.rmdir()
            raise
    return output / name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="exact GitHub release tag supplied by the publisher")
    parser.add_argument("package", help="exact release asset filename")
    parser.add_argument("--commit", required=True, help="independently obtained full Git commit")
    parser.add_argument("--public-key", required=True, type=Path, help="independently pinned publisher key")
    parser.add_argument("--output-dir", required=True, type=Path, help="new directory under an existing parent")
    args = parser.parse_args()
    try:
        package = fetch_package(args.tag, args.package, args.commit, args.public_key, args.output_dir)
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Package download failed: {error}\n")
    print(package)


if __name__ == "__main__":
    main()
