"""Assemble a native x86-64 pacman package with makepkg."""

import fcntl
import hashlib
import os
import re
import shutil
import subprocess

from native_layout import PACKAGE_DIR, PRIVATE, PUBLIC, package_hooks


def package_version(version, epoch, revision):
    version = version.replace("-", ".")
    if not re.fullmatch(r"[0-9A-Za-z.+]+", version):
        raise SystemExit("Cargo workspace version cannot be used in the Arch package")
    return f"{version}.r{epoch}.g{revision[:12]}"


def check_tools():
    if os.geteuid() == 0:
        raise SystemExit("Build the Arch package as a regular user")
    for name in ("makepkg", "pacman", "fakeroot", "zstd"):
        if shutil.which(name) is None:
            raise SystemExit(f"Arch packaging requires {name} (install base-devel)")


def write_package(destination, payload_archive, version, epoch, target_dir, glibc_minimum,
                  *, profile, package_release=1, build_root=None):
    if profile is not PRIVATE and profile is not PUBLIC:
        raise ValueError("Select a defined native package profile")
    # makepkg includes the recipe and build paths in .BUILDINFO.
    recipe_dir = target_dir / "arch-package" / (version if profile is PRIVATE else f"{profile.name}-{version}")
    recipe_dir.mkdir(parents=True, exist_ok=True)
    with (recipe_dir / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with payload_archive.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        recipe = (PACKAGE_DIR / "PKGBUILD.in").read_text()
        hooks = package_hooks(profile, "arch")
        for name, script in hooks.items():
            (recipe_dir / name).write_bytes(script)
        glibc_dependency = f"glibc>={glibc_minimum}" if glibc_minimum else "glibc"
        substitutions = {
            "@VERSION@": version,
            "@PACKAGE_RELEASE@": str(package_release),
            "@PAYLOAD_SHA256@": digest,
            "@GLIBC_DEPENDENCY@": glibc_dependency,
            "@PACKAGE_NAME@": profile.name,
            "@PACKAGE_DESCRIPTION@": profile.arch_description,
            "@PACKAGE_LICENSE@": profile.arch_license,
            "@INSTALL_SCRIPT@\n": "install=wobbegong.install\n" if hooks else "",
        }
        for token, value in substitutions.items():
            recipe = recipe.replace(token, value)
        (recipe_dir / "PKGBUILD").write_text(recipe)
        shutil.copyfile(payload_archive, recipe_dir / payload_archive.name)
        options = [
            "--cleanbuild", "--clean", "--noconfirm", "--nosign", "PKGEXT=.pkg.tar.zst",
        ]
        if build_root is None:
            command = [
                "makepkg", *options, f"BUILDDIR={recipe_dir}", f"SRCDEST={recipe_dir}",
                f"PKGDEST={destination.parent}",
                f"PACKAGER={profile.arch_packager}",
            ]
        else:
            command = [
                "bwrap", "--unshare-user", "--unshare-net", "--die-with-parent",
                "--ro-bind", str(build_root), "/", "--dev", "/dev", "--proc", "/proc",
                "--tmpfs", "/tmp", "--bind", str(recipe_dir), "/build",
                "--bind", str(destination.parent), "/out", "--chdir", "/build",
                "--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "HOME", "/tmp",
                "--setenv", "LC_ALL", "C", "--setenv", "SOURCE_DATE_EPOCH", str(epoch),
                "/usr/bin/makepkg", *options, "BUILDDIR=/build", "SRCDEST=/build", "PKGDEST=/out",
                f"PACKAGER={profile.arch_packager}",
            ]
        subprocess.run(
            command, cwd=recipe_dir,
            env={**os.environ, "LC_ALL": "C", "SOURCE_DATE_EPOCH": str(epoch)}, check=True,
        )
