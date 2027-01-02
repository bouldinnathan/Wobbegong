"""Build a native amd64 Debian package from the verified desktop payload."""

import hashlib
import os
import shutil
import subprocess

from native_layout import installed_files, package_hooks


GLIBC = (2, 41, 0)
SYSTEM_LIBRARIES = {
    "ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6", "libpthread.so.0",
    "libdl.so.2", "librt.so.1", "libgcc_s.so.1",
}


def package_version(version, epoch, revision):
    return f"{version}~test.{epoch}+git.{revision[:12]}-1"


def check_tools():
    for name in ("dpkg-deb", "readelf"):
        if shutil.which(name) is None:
            raise SystemExit(f"Debian packaging requires {name} (install dpkg and binutils)")


def check_abi(program, abi, glibc_minimum):
    if abi.interpreter != "/lib64/ld-linux-x86-64.so.2":
        raise SystemExit(f"{program} needs the Debian amd64 glibc dynamic loader")
    needed = set(abi.imports)
    if not needed or needed - SYSTEM_LIBRARIES:
        unknown = ", ".join(sorted(needed - SYSTEM_LIBRARIES))
        raise SystemExit(f"{program} has unsupported Debian runtime dependencies: {unknown}")
    if glibc_minimum is not None and glibc_minimum > GLIBC:
        version = ".".join(map(str, glibc_minimum))
        raise SystemExit(f"{program} requires glibc {version}; build on Debian 13 or a compatible host")


def write_package(destination, payload, manifest, license_text, version, epoch, third_party_notices=None,
                  *, profile, minimum_glibc="2.41"):
    files = installed_files(
        payload, manifest, license_text, third_party_notices, profile=profile, family="debian",
    )
    installed_size = sum((len(data) + 1023) // 1024 for data, _ in files.values())
    control = (
        f"Package: {profile.name}\nVersion: {version}\nArchitecture: amd64\n"
        f"Section: net\nPriority: optional\nMaintainer: {profile.debian_maintainer}\n"
        f"Installed-Size: {installed_size}\nDepends: libc6 (>= {minimum_glibc}), libgcc-s1\n"
        "Suggests: zenity\n"
        f"Description: {profile.debian_description}\n"
        " Local browser launcher, encrypted vault, headless daemon and CLI.\n"
    )
    md5sums = "".join(
        f"{hashlib.md5(data, usedforsecurity=False).hexdigest()}  {name}\n"
        for name, (data, _) in sorted(files.items())
    )
    files.update({"DEBIAN/control": (control.encode(), 0o644), "DEBIAN/md5sums": (md5sums.encode(), 0o644)})
    for name, script in package_hooks(profile, "debian").items():
        files[f"DEBIAN/{name}"] = (script, 0o755)
    root = destination.parent / "debian-root"
    for name, (data, mode) in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        os.utime(path, (epoch, epoch))
    for directory, _, _ in os.walk(root, topdown=False):
        os.chmod(directory, 0o755)
        os.utime(directory, (epoch, epoch))
    subprocess.run(
        ["dpkg-deb", "--root-owner-group", "--threads-max=1", "--build", str(root), str(destination)],
        env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}, check=True,
    )
    return files
