"""Fixed private tmpfs stage. Never fill or mount on an ambient filesystem."""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import subprocess
import time

VOLUME_BYTES = 8 * 1024 * 1024
VOLUME_INODES = 4096
STAGE_TIMEOUT = 300
MAX_MOUNTINFO = 2 * 1024 * 1024
MARKER = b"native-filesystem-exhaustion-v3:5\n"
POST_ANCHOR_MARKER = b"post-anchor-filesystem-v1:6\n"
POST_ANCHOR_TEST = "platform::post_anchor_tests::native_post_anchor_exhaustion"
SOURCE = "wobbegong-custody-test"


def _mounts(text: str) -> list[dict]:
    if len(text) > MAX_MOUNTINFO or len(text.splitlines()) > 4096:
        raise ValueError("invalid mount observation")
    records = []
    for line in text.splitlines():
        halves = line.split(" - ")
        if len(halves) != 2:
            raise ValueError("invalid mount observation")
        left, right = halves[0].split(), halves[1].split()
        if len(left) < 6 or len(right) != 3 or not left[0].isdigit():
            raise ValueError("invalid mount observation")
        if any(field.startswith(("shared:", "master:", "propagate_from:")) for field in left[6:]):
            raise ValueError("mount propagation not private")
        records.append({"id": left[0], "root": left[3], "path": left[4],
                        "flags": frozenset(left[5].split(",")),
                        "type": right[0], "source": right[1]})
    if not records:
        raise ValueError("missing mount observation")
    return records


def _mountinfo() -> list[dict]:
    with open("/proc/self/mountinfo", encoding="ascii") as stream:
        return _mounts(stream.read(MAX_MOUNTINFO + 1))


def _mount_path(path: Path) -> str:
    return str(path).replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011").replace("\n", "\\012")


def _validate_namespace(reference_fds: tuple[int, int]) -> None:
    # The outside _child owner opens exactly its own user/mount namespaces and
    # passes only those two references. Parent /proc namespace links may be
    # inaccessible after unshare; inherited references retain kernel identity.
    # Close both before mounting or launching any further subprocess.
    # Keep the same numeric UID/GID so the existing private D-Bus can authenticate
    # the test. No host-root mapping or privilege escalation is requested.
    if (len(reference_fds) != 2 or reference_fds[0] == reference_fds[1]
            or any(type(fd) is not int or not 3 <= fd <= 2**31 - 1 for fd in reference_fds)):
        raise ValueError("invalid namespace references")
    try:
        for kind, fd in zip(("user", "mnt"), reference_fds):
            own_path = f"/proc/self/ns/{kind}"
            own = os.readlink(own_path)
            parent = os.readlink(f"/proc/self/fd/{fd}")
            if (not re.fullmatch(rf"{kind}:\[[0-9]+\]", own)
                    or not re.fullmatch(rf"{kind}:\[[0-9]+\]", parent)):
                raise ValueError("invalid namespace references")
            current, reference = os.stat(own_path), os.fstat(fd)
            if (current.st_dev != reference.st_dev or current.st_ino == reference.st_ino
                    or own != f"{kind}:[{current.st_ino}]"
                    or parent != f"{kind}:[{reference.st_ino}]"):
                raise ValueError("private namespace required")
    finally:
        for fd in reference_fds:
            try:
                os.close(fd)
            except OSError:
                pass
    for name, identity in (("uid_map", os.getuid()), ("gid_map", os.getgid())):
        with open(f"/proc/self/{name}", encoding="ascii") as stream:
            values = stream.read(128).split()
        if identity == 0 or values != [str(identity), str(identity), "1"]:
            raise ValueError("private current-user mapping required")
    _mountinfo()  # Reject shared/slave propagation before any mount operation.


def _private_directory(path: Path, root: Path) -> bool:
    metadata = path.lstat()
    return (path.is_absolute() and path.resolve() == path and path.parent == root
            and stat.S_ISDIR(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o700
            and metadata.st_uid == os.getuid())


def _volume_record(volume: Path) -> dict | None:
    records = [item for item in _mountinfo() if item["path"] == _mount_path(volume)]
    if len(records) > 1:
        raise ValueError("ambiguous private mount")
    return records[0] if records else None


def _validate_volume(volume: Path, root: Path) -> dict:
    record = _volume_record(volume)
    if (record is None or record["root"] != "/" or record["type"] != "tmpfs"
            or record["source"] != SOURCE
            or not {"rw", "nosuid", "nodev", "noexec"} <= record["flags"]
            or not _private_directory(volume, root)
            or volume.stat().st_dev == root.stat().st_dev):
        raise ValueError("invalid private volume")
    capacity = os.statvfs(volume)
    if (not 0 < capacity.f_frsize <= 65536
            or capacity.f_blocks * capacity.f_frsize != VOLUME_BYTES
            or capacity.f_files != VOLUME_INODES):
        raise ValueError("invalid private volume bounds")
    return record


def run_stage(root: Path, test_root: Path, command: list[str], read_marker,
              reference_fds: tuple[int, int], *, repository_command: list[str]) -> int:
    """Called only after the fixed runner validates its private bus and inputs."""
    volume = root / "filesystem"
    record = None
    child = None
    success = False
    try:
        _validate_namespace(reference_fds)
        if (not _private_directory(volume, root) or any(volume.iterdir())
                or _volume_record(volume) is not None
                or os.path.lexists(test_root / "filesystem-complete.ready")
                or os.path.lexists(test_root / "post-anchor-filesystem-complete.ready")):
            raise ValueError("private volume not fresh")
        mounted = subprocess.run(
            ["mount", "--no-mtab", "--no-canonicalize", "-t", "tmpfs", "-o",
             f"size={VOLUME_BYTES},nr_inodes={VOLUME_INODES},mode=0700,nosuid,nodev,noexec",
             SOURCE, str(volume)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=5,
        )
        if mounted.returncode:
            raise ValueError("private mount refused")
        record = _validate_volume(volume, root)
        deadline = time.monotonic() + STAGE_TIMEOUT
        env = os.environ.copy()
        env["WOBBEGONG_RUN_NATIVE_FILESYSTEM_TEST"] = "1"
        env["WOBBEGONG_NATIVE_FILESYSTEM_ROOT"] = str(volume)
        # Only the validated fixed endpoint command plus this fixed test filter.
        child = subprocess.Popen(command + ["filesystem::"], env=env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL,
                                 cwd=Path(__file__).resolve().parent.parent)
        if child.wait(timeout=max(0.0, deadline - time.monotonic())) != 0:
            raise ValueError("private filesystem test failed")
        if not read_marker(test_root / "filesystem-complete.ready", MARKER):
            raise ValueError("private filesystem evidence missing")
        if time.monotonic() >= deadline:
            raise ValueError("private filesystem deadline exceeded")
        if os.path.lexists(test_root / "post-anchor-filesystem-complete.ready"):
            raise ValueError("private post-anchor marker not fresh")
        post_env = env.copy()
        post_env.pop("WOBBEGONG_RUN_NATIVE_FILESYSTEM_TEST", None)
        post_env["WOBBEGONG_RUN_NATIVE_POST_ANCHOR_TEST"] = "1"
        child = subprocess.Popen(repository_command + ["--exact", POST_ANCHOR_TEST], env=post_env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL,
                                 cwd=Path(__file__).resolve().parent.parent)
        if child.wait(timeout=max(0.0, deadline - time.monotonic())) != 0:
            raise ValueError("private post-anchor test failed")
        if time.monotonic() > deadline:
            raise ValueError("private filesystem deadline exceeded")
        if not read_marker(test_root / "post-anchor-filesystem-complete.ready", POST_ANCHOR_MARKER):
            raise ValueError("private post-anchor evidence missing")
        success = True
    except (OSError, ValueError, subprocess.TimeoutExpired):
        success = False
    finally:
        if child is not None and child.poll() is None:
            # This Popen child is owned; no test-provided PID or process group.
            child.kill()
            child.wait(timeout=5)
        if record is not None:
            try:
                if _validate_volume(volume, root) != record:
                    raise ValueError("private mount changed")
                result = subprocess.run(["umount", "--no-mtab", "--", str(volume)],
                                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, timeout=5)
                if result.returncode or _volume_record(volume) is not None:
                    success = False
            except (OSError, ValueError, subprocess.TimeoutExpired):
                success = False
        # On earlier setup failure, exiting this private namespace releases any
        # partial mount. No namespace FD or descendant may escape the outer PGID.
    if success:
        print("NATIVE_CUSTODY_POST_ANCHOR_OK")
    print("NATIVE_CUSTODY_FILESYSTEM_OK" if success else "NATIVE_CUSTODY_FILESYSTEM_FAILED")
    return 0 if success else 1
