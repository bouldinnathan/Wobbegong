#!/usr/bin/env python3
"""Package existing public contact artifacts; no signature or contact verification."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat
import struct
import tempfile

MAGIC = b"WBG-INVITE\x00\x01"
MAX_INVITE = 512
MAX_HISTORY = 144 * 1024


def bounded_file(path: Path, maximum: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
            raise ValueError("invalid input bounds or file type")
        value = stream.read(maximum + 1)
        if len(value) != info.st_size:
            raise ValueError("input length changed")
        return value


def package(invite: Path, history: Path, output: Path) -> None:
    invitation = bounded_file(invite, MAX_INVITE)
    identity_history = bounded_file(history, MAX_HISTORY)
    header = MAGIC + struct.pack(">II", len(invitation), len(identity_history))
    # Publish only a complete file and never replace an existing output, including
    # a symlink. The temporary file is private and removed on every exit path.
    fd, temporary = tempfile.mkstemp(prefix=".wbg-invitation-", dir=output.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(header)
            stream.write(invitation)
            stream.write(identity_history)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, output, follow_symlinks=False)
    finally:
        os.unlink(temporary)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--invite", type=Path, required=True)
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        package(args.invite, args.history, args.output)
    except (OSError, ValueError):
        parser.exit(1, "Invitation file not created: invalid inputs or unavailable output.\n")
    print("Invitation file created. Contact comparison is still required.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
