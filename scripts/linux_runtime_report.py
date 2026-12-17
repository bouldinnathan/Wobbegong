"""Record the shared libraries resolved at startup on one Linux test host."""

import hashlib
from pathlib import Path
import platform
import re
import shutil
import subprocess

from package_sbom import NATIVE_NAME, read_linux_abi


GLIBC_LOADERS = {"/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"}
VIRTUAL_LIBRARIES = {"linux-vdso.so.1", "linux-gate.so.1"}


def resolved_libraries(output):
    libraries = {}
    for index, line in enumerate(output.splitlines()):
        line = line.strip()
        # The glibc loader on ARM64 can list an unnamed entry before the libraries.
        if index == 0 and re.fullmatch(r"\(0x[0-9a-fA-F]+\)", line):
            continue
        match = re.fullmatch(r"(.+?) \(0x[0-9a-fA-F]+\)", line)
        if not match:
            raise ValueError("Unexpected output from the Linux library resolver")
        resolution = match[1]
        if resolution in VIRTUAL_LIBRARIES:
            continue
        name, separator, location = resolution.partition(" => ")
        path = Path(location if separator else name)
        if not separator:
            name = path.name
        if not path.is_absolute() or not NATIVE_NAME.fullmatch(name) or name in libraries:
            raise ValueError("The Linux loader did not resolve every library to a unique file")
        libraries[name] = path
    if not libraries:
        raise ValueError("The Linux loader did not report any library files")
    return libraries


def _query(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=5, env={"LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def _pacman_owner(program, path):
    owners = (_query([program, "-Qoq", "--", str(path)]) or "").splitlines()
    if len(owners) != 1:
        return None
    fields = (_query([program, "-Q", "--", owners[0]]) or "").split()
    if len(fields) == 2 and fields[0] == owners[0]:
        return {"manager": "pacman", "name": fields[0], "version": fields[1]}
    return None


def _dpkg_owner(program, path):
    candidate = str(path)
    paths = [candidate]
    if candidate.startswith(("/usr/lib/", "/usr/lib64/")):
        paths.append(candidate.removeprefix("/usr"))
    elif candidate.startswith(("/lib/", "/lib64/")):
        paths.append("/usr" + candidate)
    for location in paths:
        results = (_query([program, "-S", "--", location]) or "").splitlines()
        entries = [line.partition(": ") for line in results]
        owners = [owner for owner, _, owned_file in entries if owned_file == location]
        if len(owners) == 1 and re.fullmatch(r"[a-z0-9+.\-]+(?::[a-z0-9\-]+)?", owners[0]):
            package = owners[0]
            fields = (_query([program, "-W", "-f=${binary:Package}\t${Version}\t${db:Status-Status}",
                              "--", package]) or "").split("\t")
            if len(fields) == 3 and fields[0] == package and fields[1] and fields[2] == "installed":
                return {"manager": "dpkg", "name": fields[0], "version": fields[1]}
    return None


def _package_manager(os_release):
    families = {os_release.get("ID"), *os_release.get("ID_LIKE", "").split()}
    if "arch" in families and (program := shutil.which("pacman")):
        return program, _pacman_owner
    if families & {"debian", "ubuntu"} and (program := shutil.which("dpkg-query")):
        return program, _dpkg_owner
    return None, None


def _sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def collect_linux_runtime(binaries, commit):
    reader = shutil.which("readelf")
    if reader is None:
        raise ValueError("The Linux runtime report needs readelf from binutils")
    try:
        os_release = platform.freedesktop_os_release()
    except OSError:
        os_release = {}
    manager, package_owner = _package_manager(os_release)

    observed = {}
    programs = {}
    for name, binary in binaries.items():
        abi = read_linux_abi(binary.read_bytes(), reader)
        if abi.interpreter not in GLIBC_LOADERS:
            raise ValueError("The Linux runtime report needs the x86-64 or ARM64 system glibc loader")
        output = _query([abi.interpreter, "--list", str(binary)])
        if output is None:
            raise ValueError(f"The Linux loader could not resolve dependencies for {name}")
        resolutions = resolved_libraries(output)
        if not set(abi.imports).issubset(resolutions):
            raise ValueError(f"The Linux loader omitted a declared dependency for {name}")
        libraries = []
        for soname, path in sorted(resolutions.items()):
            real_path = path.resolve(strict=True)
            if real_path not in observed:
                owner = package_owner(manager, real_path) if package_owner else None
                observed[real_path] = {"sha256": _sha256(real_path), "package": owner}
            libraries.append({"name": soname, **observed[real_path]})
        programs[name] = {"sha256": _sha256(binary), "libraries": libraries}
    return {
        "schema": "wobbegong-linux-runtime.v1",
        "source_commit": commit,
        "host": {
            "distribution": os_release.get("ID"), "version": os_release.get("VERSION_ID"),
            "architecture": platform.machine(), "kernel": platform.release(),
        },
        "programs": programs,
    }
