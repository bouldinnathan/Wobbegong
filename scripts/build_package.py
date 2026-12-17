#!/usr/bin/env python3
"""Build private test packages or collect outputs built from one Git commit."""

import argparse
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import urllib.request

from package_manifest import (
    MANIFEST_NAME, MAX_MANIFEST_BYTES, PACKAGE_SUFFIXES, SIGNATURE_NAMESPACE, commit_id,
    describe_artifact, read_bounded, unique_fields, write_manifest,
)
from package_sbom import sbom_path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BATCH = ("linux", "android", "windows")
TARGETS = ("linux", "native-profile", "linux-arm64", "debian", "arch", "android", "windows")
LINUX_ARM64_RUST_TARGET = "aarch64-unknown-linux-gnu"
WINDOWS_RUST_TARGET = "x86_64-pc-windows-gnullvm"
LLVM_MINGW_VERSION = "20261117"
LLVM_MINGW_NAME = f"llvm-mingw-{LLVM_MINGW_VERSION}-ucrt-ubuntu-22.04-x86_64"
LLVM_MINGW_SHA256 = "e7a15a49a2ea95e9f3d8a9d0cfabe5052a4b10fb4777cc54de5a8c27b64bb701"


def windows_toolchain(target_dir):
    tools_dir = target_dir / "windows-toolchain"
    tools_dir.mkdir(parents=True, exist_ok=True)
    toolchain = tools_dir / LLVM_MINGW_NAME
    if toolchain.is_dir():
        return toolchain
    print("Downloading the pinned LLVM-MinGW toolchain.", file=sys.stderr)
    asset = f"{LLVM_MINGW_NAME}.tar.xz"
    url = f"https://github.com/mstorsjo/llvm-mingw/releases/download/{LLVM_MINGW_VERSION}/{asset}"
    with tempfile.TemporaryDirectory(dir=tools_dir) as directory:
        work = Path(directory)
        archive = work / asset
        with urllib.request.urlopen(url, timeout=60) as response, archive.open("wb") as stream:
            shutil.copyfileobj(response, stream)
        with archive.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != LLVM_MINGW_SHA256:
                raise SystemExit("LLVM-MinGW download checksum mismatch")
        subprocess.run(["tar", "-xJf", archive, "-C", work], check=True)
        try:
            (work / LLVM_MINGW_NAME).rename(toolchain)
        except OSError:
            if not toolchain.is_dir():
                raise
    return toolchain


def rust_environment(rustup, selected):
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    find_cargo = [rustup, "which", "--toolchain", channel, "cargo"]
    try:
        cargo = subprocess.check_output(find_cargo, cwd=ROOT, text=True, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        subprocess.run(
            [rustup, "toolchain", "install", channel, "--profile", "minimal", "--no-self-update"],
            cwd=ROOT, check=True,
        )
        cargo = subprocess.check_output(find_cargo, cwd=ROOT, text=True)
    triples = []
    if "linux-arm64" in selected and platform.machine() != "aarch64":
        triples.append(LINUX_ARM64_RUST_TARGET)
    if "android" in selected:
        triples += ["aarch64-linux-android", "x86_64-linux-android"]
    if "windows" in selected:
        triples.append(WINDOWS_RUST_TARGET)
    if triples:
        subprocess.run([rustup, "target", "add", "--toolchain", channel, *triples], cwd=ROOT, check=True)
    env = os.environ.copy()
    env["PATH"] = str(Path(cargo.strip()).parent) + os.pathsep + env["PATH"]
    return env


def source_revision():
    git = ["git", "-C", str(ROOT)]
    if subprocess.check_output([*git, "status", "--porcelain", "--untracked-files=no"]):
        raise SystemExit("Commit tracked changes before packaging")
    return subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()


def build_manifest_entries(directory, revision):
    raw = read_bounded(directory / MANIFEST_NAME, MAX_MANIFEST_BYTES, "build manifest")
    manifest = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(manifest, dict) or manifest.get("format") != SIGNATURE_NAMESPACE:
        raise ValueError("unsupported build manifest format")
    if manifest.get("source_commit") != revision:
        raise ValueError("a build manifest differs from the expected source commit")
    entries = manifest.get("artifacts")
    if not isinstance(entries, dict) or not entries:
        raise ValueError("expected packages and their inventories in every build manifest")
    if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]*", name) for name in entries):
        raise ValueError("a build manifest contains an unsafe filename")
    packages = {name for name in entries if name.endswith(PACKAGE_SUFFIXES)}
    if not packages or set(entries) != packages | {sbom_path(Path(name)).name for name in packages}:
        raise ValueError("each package must have exactly one CycloneDX inventory")
    return entries


def collect_packages(directories, output, revision):
    revision = commit_id(revision)
    if output.exists() or output.is_symlink():
        raise ValueError("--output-dir must name a new directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".wbg-package-collection-", dir=output.parent) as directory:
        stage = Path(directory)
        artifacts = []
        expected_entries = {}
        for source in directories:
            for name, entry in build_manifest_entries(source, revision).items():
                path = source / name
                size = entry.get("size_bytes") if isinstance(entry, dict) else None
                if type(size) is not int or size <= 0 or path.is_symlink():
                    raise ValueError("a build manifest entry must identify a nonempty regular file")
                copy = stage / name
                if copy.exists():
                    raise ValueError(f"duplicate package or inventory filename: {name}")
                with copy.open("xb") as snapshot:
                    actual = describe_artifact(path, expected_size=size, snapshot=snapshot)
                if actual != entry:
                    raise ValueError(f"build output does not match its manifest: {name}")
                artifacts.append(copy)
                expected_entries[name] = entry
        manifest = write_manifest(stage, revision, artifacts)
        if manifest.stat().st_size > MAX_MANIFEST_BYTES:
            raise ValueError("combined package manifest exceeds the verifier size limit")
        if build_manifest_entries(stage, revision) != expected_entries:
            raise ValueError("a staged package or inventory changed during collection")
        output.mkdir(mode=0o700)
        # Publish the manifest last, after every verified file is in place.
        for path in [*artifacts, manifest]:
            os.link(path, output / path.name)
    return output / MANIFEST_NAME


def collect_command(arguments):
    parser = argparse.ArgumentParser(prog="build_package.py collect", description="Collect trusted build outputs.")
    parser.add_argument("directories", type=Path, nargs="+", help="output directories from separate package builds")
    parser.add_argument("--commit", required=True, help="expected full Git commit ID")
    parser.add_argument("--output-dir", required=True, type=Path, help="new directory for the collected packages")
    args = parser.parse_args(arguments)
    try:
        manifest = collect_packages(args.directories, args.output_dir, args.commit)
    except (OSError, ValueError, RecursionError) as error:
        parser.exit(1, f"Package collection failed: {error}\n")
    print(f"Unsigned package manifest: {manifest}")


def build_packages(selected, target_dir, output, env, sdk, jobs, revision):
    common = ["--target-dir", str(target_dir), "--output-dir", str(output), "--jobs", str(jobs)]
    for target in selected:
        if source_revision() != revision:
            raise SystemExit("Source commit changed during packaging")
        if target == "android":
            command = ["clients/wobbegong-android/build.py", "--sdk", str(Path(sdk).resolve())]
        elif target == "linux-arm64":
            command = ["packaging/wobbegong-secure-linux/build.py", "--linux-target", LINUX_ARM64_RUST_TARGET]
        else:
            command = ["packaging/wobbegong-secure-linux/build.py", "--platform", target]
            if target == "windows":
                command.extend(["--windows-toolchain", str(windows_toolchain(target_dir))])
        subprocess.run([sys.executable, *command, *common], cwd=ROOT, env=env, check=True)
    if source_revision() != revision:
        raise SystemExit("Source commit changed during packaging")
    artifacts = sorted(
        path for path in output.iterdir()
        if path.is_file() and path.name.endswith(PACKAGE_SUFFIXES)
    )
    if len(artifacts) != len(selected):
        raise SystemExit("Expected one artifact for each selected target")
    sidecars = [sbom_path(artifact) for artifact in artifacts]
    if not all(path.is_file() for path in sidecars):
        raise SystemExit("Expected a CycloneDX SBOM for every package")
    write_manifest(output, revision, artifacts + sidecars)


def main():
    if sys.argv[1:2] == ["collect"]:
        collect_command(sys.argv[2:])
        return
    parser = argparse.ArgumentParser(description=__doc__, epilog="See build_package.py collect --help to combine builds.")
    parser.add_argument(
        "targets", nargs="+", choices=(*TARGETS, "all"),
        help="one or more targets. The all preset builds Linux x86-64, Android, and Windows.",
    )
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target")
    parser.add_argument("--output-dir", type=Path, help="new directory for the artifacts")
    parser.add_argument("--sdk", type=Path, help="Android SDK directory")
    default_jobs = max(1, min(8, int((os.cpu_count() or 1) * 0.8)))
    parser.add_argument("--jobs", type=int, default=default_jobs)
    args = parser.parse_args()
    if "all" in args.targets and args.targets != ["all"]:
        parser.error("use all on its own or list targets explicitly")
    if len(args.targets) != len(set(args.targets)):
        parser.error("list each target only once")
    selected = DEFAULT_BATCH if args.targets == ["all"] else args.targets
    if platform.system() != "Linux":
        parser.error("build these packages on Linux")
    machine = platform.machine()
    if "linux-arm64" in selected and machine not in ("aarch64", "x86_64"):
        parser.error("Linux ARM64 packaging requires an ARM64 or x86-64 Linux build host")
    if machine != "x86_64" and (set(selected) - {"linux", "native-profile", "linux-arm64"}):
        parser.error("Debian, Arch, Android, and Windows packages require an x86-64 Linux build host")
    if machine == "aarch64" and {"linux", "linux-arm64"} <= set(selected):
        parser.error("linux and linux-arm64 build the same archive on an ARM64 host")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    revision = source_revision()

    target_dir = args.target_dir.resolve()
    sdk = args.sdk or os.getenv("ANDROID_SDK_ROOT") or os.getenv("ANDROID_HOME") or target_dir / "android-toolchain"
    if "android" in selected and not Path(sdk).is_dir():
        parser.error("set --sdk or ANDROID_HOME to the prepared Android SDK")
    rustup = shutil.which("rustup") or Path.home() / ".cargo/bin/rustup"
    if not Path(rustup).is_file():
        parser.error("install Rustup and the toolchain in rust-toolchain.toml")

    output = None
    if args.output_dir is not None:
        output = args.output_dir.parent.resolve() / args.output_dir.name
        if output.exists() or output.is_symlink():
            parser.error("--output-dir must name a new directory")
        parent = output.parent
    else:
        parent = target_dir / "test-packages"
    parent.mkdir(parents=True, exist_ok=True)
    env = rust_environment(rustup, selected)
    with tempfile.TemporaryDirectory(prefix=".wbg-package-build-", dir=parent) as staging:
        stage = Path(staging) / "packages"
        stage.mkdir(mode=0o700)
        build_packages(selected, target_dir, stage, env, sdk, args.jobs, revision)
        if source_revision() != revision:
            raise SystemExit("Source commit changed during packaging")
        if output is None:
            output = Path(tempfile.mkdtemp(prefix="build-", dir=parent))
        else:
            try:
                output.mkdir(mode=0o700)
            except FileExistsError:
                parser.error("--output-dir must name a new directory")
        try:
            stage.replace(output)
        except OSError:
            with suppress(OSError):
                output.rmdir()
            raise
    print(f"Unsigned package manifest: {output / MANIFEST_NAME}")
    print(f"Test packages: {output}")


if __name__ == "__main__":
    main()
