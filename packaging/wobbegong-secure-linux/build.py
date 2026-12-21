#!/usr/bin/env python3
"""Build a private desktop test package from a clean Wobbegong commit."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

import arch
import debian
from native_layout import PRIVATE, installed_files


PACKAGE_DIR = Path(__file__).resolve().parent
ROOT = PACKAGE_DIR.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from package_sbom import (
    cargo_build_packages, read_linux_abi, read_native_imports, render_third_party_notices, sbom_path, write_sbom,
)
from install_linux import NATIVE_PROFILE_PROGRAMS, NATIVE_UNIT_TEMPLATES, native_build_arguments
from packaged_ui import (
    SOURCE_COMMIT_ENV, UI_DIGEST_ENV, read_ui_assets, ui_digest, verify_embedded_source_commit,
    verify_embedded_ui,
)

BINARIES = ("wobbegong", "wbgd", "wbg")
WINDOWS_TARGET = "x86_64-pc-windows-gnullvm"


def git(*arguments):
    return subprocess.check_output(["git", *arguments], cwd=ROOT, text=True).strip()


def archive_entry(archive, name, data, mode):
    entry = tarfile.TarInfo(name)
    entry.size = len(data)
    entry.mode = mode
    archive.addfile(entry, io.BytesIO(data))


def write_archive(path, package, files, build_windows):
    if build_windows:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, (data, _) in sorted(files.items()):
                archive.writestr(zipfile.ZipInfo(f"{package}/{name}"), data, zipfile.ZIP_DEFLATED)
        return
    with path.open("wb") as stream:
        with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|") as archive:
                for name, (data, mode) in sorted(files.items()):
                    archive_entry(archive, f"{package}/{name}", data, mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--platform", choices=("linux", "native-profile", "windows", "debian", "arch"), default="linux")
    parser.add_argument("--linux-target", choices=("aarch64-unknown-linux-gnu",), help="build a Linux ARM64 archive")
    parser.add_argument("--windows-toolchain", type=Path, help="LLVM-MinGW toolchain directory")
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()

    if platform.system() != "Linux":
        parser.error("build these archives on Linux")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    build_windows = args.platform == "windows"
    build_debian = args.platform == "debian"
    build_arch = args.platform == "arch"
    native_profile = args.platform == "native-profile"
    if args.linux_target and args.platform != "linux":
        parser.error("--linux-target applies only to the Linux archive")
    if build_windows and not args.windows_toolchain:
        parser.error("Windows builds require --windows-toolchain")
    reader = (args.windows_toolchain.resolve() / "bin/llvm-readobj" if build_windows else shutil.which("readelf"))
    if reader is None or not Path(reader).is_file():
        parser.error("Package inventory needs LLVM-MinGW llvm-readobj for Windows or binutils readelf for Linux")
    if git("status", "--porcelain", "--untracked-files=no"):
        parser.error("commit tracked changes before packaging")

    revision = git("rev-parse", "HEAD")
    if not build_windows and not native_profile:
        epoch = int(git("--no-replace-objects", "show", "-s", "--format=%ct", revision))
        if epoch <= 0:
            parser.error("Linux packaging requires a positive source commit timestamp")
    assets = read_ui_assets()
    target_dir = args.target_dir.resolve()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    host_architecture = platform.machine()
    architecture = "x86_64" if build_windows else host_architecture
    if args.linux_target:
        architecture = args.linux_target.split("-", 1)[0]
    if build_debian or build_arch:
        import tomllib

        if architecture != "x86_64":
            parser.error("native test packaging requires an x86-64 build host")
        version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
        if build_debian:
            debian.check_tools()
            debian_version = debian.package_version(version, epoch, revision)
            destination = output_dir / f"{PRIVATE.name}_{debian_version}_amd64.deb"
        else:
            arch.check_tools()
            arch_version = arch.package_version(version, epoch, revision)
            destination = output_dir / f"{PRIVATE.name}-{arch_version}-1-x86_64.pkg.tar.zst"
    else:
        if native_profile:
            package = f"wobbegong-native-profile-private-{revision[:12]}-linux-{architecture}"
        else:
            package = f"wobbegong-secure-private-{revision[:12]}-{args.platform}-{architecture}"
        extension = ".zip" if build_windows else ".tar.gz"
        destination = output_dir / (package + extension)
    if any(path.exists() or path.is_symlink() for path in (destination, sbom_path(destination))):
        parser.error("archive or SBOM already exists in the output directory")

    build = ["cargo", "build", "--locked", "--release"]
    if native_profile:
        build.extend(native_build_arguments(NATIVE_PROFILE_PROGRAMS, True))
    else:
        build.extend(["--no-default-features", "--package", "wbg-daemon", "--bins"])
    build.extend(["--jobs", str(args.jobs), "--target-dir", str(target_dir)])
    env = {**os.environ, UI_DIGEST_ENV: ui_digest(assets), SOURCE_COMMIT_ENV: revision}
    # In particular, vendored OpenSSL otherwise records the wall clock in
    # every executable. The publication time of signed indexes is separate.
    if not build_windows and not native_profile:
        env["SOURCE_DATE_EPOCH"] = str(epoch)
    build_dir = target_dir / "release"
    install_doc = PACKAGE_DIR / ("NATIVE_PROFILE_INSTALL.md" if native_profile else "INSTALL.md")
    bin_names = NATIVE_PROFILE_PROGRAMS if native_profile else BINARIES
    build_details = {}
    runtime_files = {}
    platform_files = {}
    if build_windows:
        toolchain = args.windows_toolchain.resolve()
        tool_bin = toolchain / "bin"
        compiler = tool_bin / "x86_64-w64-mingw32-clang"
        archiver = tool_bin / "llvm-ar"
        unwind = toolchain / "x86_64-w64-mingw32/bin/libunwind.dll"
        toolchain_license = toolchain / "LICENSE.TXT"
        if not all(path.is_file() for path in (compiler, archiver, unwind, toolchain_license)):
            parser.error("the LLVM-MinGW compiler, archiver, or runtime files are missing")
        env.update({
            "PATH": str(tool_bin) + os.pathsep + env["PATH"],
            "CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER": str(compiler),
            "CC_x86_64_pc_windows_gnullvm": str(compiler),
            "AR_x86_64_pc_windows_gnullvm": str(archiver),
        })
        build.extend(["--target", WINDOWS_TARGET])
        build_dir = target_dir / WINDOWS_TARGET / "release"
        windows_package = PACKAGE_DIR.with_name("wobbegong-secure-windows")
        install_doc = windows_package / "INSTALL.md"
        bin_names = tuple(name + ".exe" for name in BINARIES)
        runtime_files["bin/libunwind.dll"] = unwind.read_bytes()
        platform_files["install.ps1"] = ((windows_package / "install.ps1").read_bytes(), 0o644)
        platform_files["LLVM-MinGW-LICENSE.txt"] = (toolchain_license.read_bytes(), 0o644)
        build_details = {
            "rust_target": WINDOWS_TARGET,
            "linker": subprocess.check_output([compiler, "--version"], text=True).splitlines()[0],
        }
    elif build_debian:
        build_details = {"debian_package_version": debian_version, "libc6_minimum": "2.41"}
    elif build_arch:
        build_details = {"arch_package_version": arch_version + "-1"}
    else:
        platform_files["install.sh"] = ((PACKAGE_DIR / "install.sh").read_bytes(), 0o755)
        units = NATIVE_UNIT_TEMPLATES if native_profile else (
            "wobbegong-headless.service", "wobbegong-router.service",
        )
        for unit in units:
            platform_files[unit] = ((PACKAGE_DIR / unit).read_bytes(), 0o644)
        if not native_profile:
            platform_files["install-router.sh"] = ((PACKAGE_DIR / "install-router.sh").read_bytes(), 0o644)
        if native_profile:
            build_details.update(native_profile_tools=True, private_recovery_quic=True)
    if build_windows:
        rust_target = WINDOWS_TARGET
    elif args.linux_target:
        rust_target = args.linux_target
        build_details["rust_target"] = rust_target
        if architecture != host_architecture:
            for variable, default in {
                "CC_aarch64_unknown_linux_gnu": "aarch64-linux-gnu-gcc",
                "AR_aarch64_unknown_linux_gnu": "aarch64-linux-gnu-ar",
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER": "aarch64-linux-gnu-gcc",
            }.items():
                if shutil.which(env.setdefault(variable, default), path=env["PATH"]) is None:
                    parser.error(f"Linux ARM64 cross builds require {default} or a valid {variable}")
            build.extend(["--target", rust_target])
            build_dir = target_dir / rust_target / "release"
    else:
        verbose_version = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, env=env, text=True)
        rust_target = next(line.removeprefix("host: ") for line in verbose_version.splitlines() if line.startswith("host: "))
    builds = {rust_target: cargo_build_packages(build, root=ROOT, env=env)}

    payload = {f"bin/{name}": (build_dir / name).read_bytes() for name in bin_names}
    if not native_profile:
        for name, binary in payload.items():
            verify_embedded_source_commit(name, binary, revision)
        launcher = f"bin/{bin_names[0]}"
        verify_embedded_ui(launcher, payload[launcher], assets)
    payload.update(runtime_files)
    installed_prefix = "usr/" if build_debian or build_arch else ""
    linux_abis = {}
    if build_windows:
        imports = {name: (rust_target, read_native_imports(data, reader, coff=True)) for name, data in payload.items()}
    else:
        linux_abis = {installed_prefix + name: read_linux_abi(data, reader) for name, data in payload.items()}
        imports = {name: (rust_target, abi.imports) for name, abi in linux_abis.items()}
        glibc_versions = {name: abi.minimum_glibc() for name, abi in linux_abis.items()}
        glibc_floor = max((version for version in glibc_versions.values() if version is not None), default=None)
        if glibc_floor is not None:
            parts = glibc_floor if glibc_floor[2] else glibc_floor[:2]
            build_details["elf_glibc_minimum"] = ".".join(map(str, parts))
        if build_debian:
            for name, abi in linux_abis.items():
                debian.check_abi(Path(name).name, abi, glibc_versions[name])
    manifest = json.dumps({
        "source_commit": revision,
        "embedded_source_commit": not native_profile,
        "architecture": architecture,
        "experimental_remote": False,
        **({} if native_profile else {"pinned_remote_relays": True}),
        "rustc": subprocess.check_output(["rustc", "--version"], cwd=ROOT, text=True).strip(),
        **build_details,
    }, indent=2, sort_keys=True) + "\n"
    license_text = (ROOT / "LICENSE_POLICY.md").read_bytes()
    third_party_notices = render_third_party_notices(
        builds, root=ROOT, artifact_name=destination.name, revision=revision,
        native_imports=imports, payload=payload,
    )
    with tempfile.TemporaryDirectory(dir=output_dir) as staging:
        archive = Path(staging) / destination.name
        if build_debian:
            files = debian.write_package(
                archive, payload, manifest.encode(), license_text, debian_version, epoch,
                third_party_notices=third_party_notices, profile=PRIVATE,
            )
        elif build_arch:
            files = installed_files(
                payload, manifest.encode(), license_text, third_party_notices,
                profile=PRIVATE, family="arch",
            )
            payload_archive = archive.with_name("wobbegong-payload.tar.gz")
            write_archive(payload_archive, "wobbegong-payload", files, False)
            arch.write_package(archive, payload_archive, arch_version, epoch, target_dir,
                               build_details.get("elf_glibc_minimum"), profile=PRIVATE)
        else:
            checksums = "".join(
                f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(payload.items())
            )
            files = {
                **{name: (data, 0o755) for name, data in payload.items()},
                "INSTALL.md": (install_doc.read_bytes(), 0o644),
                "LICENSE_POLICY.md": (license_text, 0o644),
                "THIRD_PARTY_NOTICES.txt": (third_party_notices, 0o644),
                "SHA256SUMS": (checksums.encode(), 0o644),
                "build.json": (manifest.encode(), 0o644),
                **platform_files,
            }
            write_archive(archive, package, files, build_windows)
        sbom = write_sbom(archive, destination.name, revision, builds, root=ROOT,
                          ui_assets={} if native_profile else assets,
                          payload={name: data for name, (data, _) in files.items()}, native_imports=imports,
                          linux_abis=linux_abis)
        if (git("rev-parse", "HEAD") != revision
                or git("status", "--porcelain", "--untracked-files=no")
                or read_ui_assets() != assets):
            parser.error("source changed during the build")
        os.link(archive, destination)
        os.link(sbom, sbom_path(destination))

    print(destination)


if __name__ == "__main__":
    main()
