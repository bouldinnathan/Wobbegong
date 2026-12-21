#!/usr/bin/env python3
"""Stage a private Home Assistant router from trusted local Linux amd64 builds."""

import argparse
from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import re
import stat
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "packaging/home-assistant/router"
TEMPLATES = ("Dockerfile", "config.yaml", "DOCS.md", "run.py", "translations/en.yaml")
BINARIES = ("wbg", "wbgd")
DEFAULT_BIN = ROOT / "target/release"
NUMBER = r"(?:0|[1-9][0-9]*)"
VERSION = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?")


def check_version(value):
    # Home Assistant also uses the version as an image tag. Exclude '+' metadata.
    match = VERSION.fullmatch(value) if len(value) <= 128 else None
    if not match or any(part.isdigit() and len(part) > 1 and part.startswith("0")
                        for part in (match[1] or "").split(".")):
        raise ValueError("Use a version such as 0.1.4-dev.1 or 0.1.4.")


@contextmanager
def directory(path):
    """Pin each directory component without resolving a link or a parent traversal."""
    if ".." in path.parts:
        raise ValueError("Choose paths without parent traversals.")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor or ".", flags)
    try:
        for part in (path.parts[1:] if path.anchor else path.parts):
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def copy_input(source, name, target, version, seen):
    program = name in BINARIES
    path = source / name
    with directory(path.parent) as folder:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=folder)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        identity = info.st_dev, info.st_ino
        limit = 256 * 1024 * 1024 if program else 1024 * 1024
        # Cargo can link an executable from its deps directory. Copy its bytes,
        # never a link, and never allow two app inputs to name the same file.
        if (not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit or identity in seen
                or (not program and info.st_nlink != 1)):
            raise ValueError(f"Invalid or aliased input for {name}.")
        seen.add(identity)
        data = stream.read(info.st_size + 1)
        if len(data) != info.st_size or os.fstat(fd).st_ctime_ns != info.st_ctime_ns:
            raise ValueError(f"The input for {name} changed during staging.")
    if program:
        if (not info.st_mode & 0o111 or info.st_mode & 0o6000 or len(data) < 64
                or not data.startswith(b"\x7fELF\x02\x01\x01") or data[7] not in (0, 3)
                or data[16:18] not in (b"\x02\x00", b"\x03\x00") or data[18:20] != b"\x3e\x00"):
            raise ValueError(f"Use a trusted executable Linux x86-64 build of {name}.")
    elif name == "config.yaml":
        text = data.decode("utf-8")
        fields = re.findall(r"^version[ \t]*:.*$", text, re.MULTILINE)
        field = re.fullmatch(r'version: "([^"]+)"', fields[0]) if len(fields) == 1 else None
        if not field:
            raise ValueError("Expected one quoted version in config.yaml.")
        check_version(field[1])
        if version is None:
            version = field[1]
        data = re.sub(r"^version: .*$", f'version: "{version}"', text, flags=re.MULTILINE).encode()
    with (target / name).open("xb") as output:
        output.write(data)
        os.fchmod(output.fileno(), 0o755 if program else 0o644)
    return version


def stage(output_dir: Path, bin_dir: Path = DEFAULT_BIN, version: str | None = None) -> str:
    if version is not None:
        check_version(version)
    if output_dir.name in ("", ".."):
        raise ValueError("Choose a new app directory.")
    with directory(output_dir.parent) as parent:
        location = os.fstat(parent)
        if location.st_uid not in (0, os.geteuid()) or (
                location.st_mode & 0o022 and not location.st_mode & stat.S_ISVTX):
            raise ValueError("Use an output parent protected against other users replacing its entries.")
        base = Path(f"/proc/self/fd/{parent}")
        if os.path.lexists(base / output_dir.name):
            raise ValueError("Choose a new app directory. Existing output will not be replaced.")
        with tempfile.TemporaryDirectory(prefix=".wbg-ha-", dir=base) as scratch:
            target = Path(scratch)
            (target / "translations").mkdir()
            seen = set()
            for name in TEMPLATES:
                version = copy_input(TEMPLATE, name, target, version, seen)
            for name in BINARIES:
                copy_input(bin_dir, name, target, version, seen)
            # Linux RENAME_NOREPLACE also protects an empty directory or link
            # that appeared after the initial destination check.
            rename = ctypes.CDLL(None, use_errno=True).renameat2
            rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
            if rename(parent, os.fsencode(target.name), parent, os.fsencode(output_dir.name), 1):
                raise OSError(ctypes.get_errno(), "Cannot publish the new app directory.")
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path, help="new directory under an existing Linux directory")
    parser.add_argument("--bin-dir", type=Path, default=DEFAULT_BIN, help="trusted wbg and wbgd (default target/release)")
    parser.add_argument("--version", help="override the template version, e.g. 0.1.4-dev.2")
    try:
        version = stage(**vars(parser.parse_args()))
    except ValueError as error:
        parser.exit(1, f"Staging refused. {error}\n")
    except (AttributeError, OSError):
        parser.exit(1, "Check Linux file permissions, links, input files and the unused output path.\n")
    print(f"Staged private Home Assistant router {version} for Linux x86-64.")


if __name__ == "__main__":
    main()
