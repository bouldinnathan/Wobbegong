#!/usr/bin/env python3
"""Source-only owned counter/native fixture, never an installed authentication path."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import signal
import shutil
import stat
import subprocess
import sys
import tempfile

from native_profile_launcher_namespace import _bind, _command, _validate

ROOT = Path(__file__).resolve().parents[1]
BINS = ("wobbegong-client-unlock-context-peer-fixture",
        "wobbegong-authentication-held-prompt-fixture",
        "wobbegong-client-profile-peer-fixture", "wobbegong-client-session-peer-fixture")
FILTER = "integration_evidence::native_authentication_attempts::peer::encrypted::client_tests::native_composition_"
FILTERS = {"counter": FILTER,
           "desktop-binding": FILTER.removesuffix("native_composition_") +
           "native_desktop_configuration_refuses_before_connection_or_debit"}


def _stage_file(source: Path, destination: Path, limit: int = 64 * 1024 * 1024) -> None:
    before = source.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
            or not 64 <= before.st_size <= limit
            or stat.S_IMODE(before.st_mode) & 0o7022):
        raise ValueError("own-build artifact refused")
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK), "rb") as stream:
        if identity(os.fstat(stream.fileno())) != identity(before):
            raise ValueError("own-build artifact refused")
        data = stream.read(limit + 1)
        if (len(data) != before.st_size or data[:4] != b"\x7fELF"
                or identity(os.fstat(stream.fileno())) != identity(before)
                or identity(source.lstat()) != identity(before)):
            raise ValueError("changing artifact refused")
    with destination.open("xb") as output:
        output.write(data)
    destination.chmod(0o555)


def _remove_staged_app(stage: Path) -> None:
    """Remove only reproducible copies, never follow a substituted app symlink."""
    if not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError("safe staged-app cleanup unavailable")
    descriptor = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            info = os.stat("app", dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError("owned staged app required for cleanup")
        # /proc anchors the parent descriptor on Linux, also on Python 3.10
        # where rmtree does not yet accept dir_fd. Its fd-safe traversal still
        # rejects a substituted app symlink and never traverses records/root.
        shutil.rmtree(f"/proc/self/fd/{descriptor}/app")
    finally:
        os.close(descriptor)


def _inner(stage: Path, uid: int, gid: int, references: tuple[int, ...], case: str) -> None:
    if case not in FILTERS:
        raise ValueError("owned test group refused")
    _validate(uid, gid, references)
    info = stage.lstat()
    if (stage.parent != ROOT / "target" or stage.resolve() != stage
            or re.fullmatch(r"wbg-attempt-native\.[A-Za-z0-9_]+", stage.name) is None
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != 0o755):
        raise ValueError("private stage refused")
    root = stage / "root"
    if root.is_symlink() or not root.is_dir() or root.stat().st_uid != uid or any(root.iterdir()):
        raise ValueError("fresh private root required")
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "-t", "tmpfs", "-o",
             "size=134217728,nr_inodes=8192,mode=0755,nosuid,nodev", "wbg-attempt-native", str(root))
    if root.stat().st_uid != 0 or root.stat().st_dev == info.st_dev:
        raise ValueError("private root refused")
    _bind(Path("/usr"), root / "usr")
    _bind(Path("/proc"), root / "proc")
    _bind(Path("/etc/ld.so.cache"), root / "etc/ld.so.cache")
    _bind(stage / "app", root / "app")
    for name in ("null", "zero", "random", "urandom"):
        _bind(Path("/dev") / name, root / "dev" / name)
    for name in ("tmp", "dev/shm"):
        directory = root / name
        directory.mkdir(mode=0o1777, parents=True, exist_ok=True)
        directory.chmod(0o1777)
    for name in ("bin", "sbin", "lib", "lib64"):
        (root / name).symlink_to("usr/lib" if name.startswith("lib") else f"usr/{name}")
    for name, contents in (("passwd", f"root:x:0:0:fixture:/:/bin/false\nfixture:x:{uid}:{gid}:fixture:/tmp:/bin/false\n"),
                           ("group", f"root:x:0:\nfixture:x:{gid}:\n")):
        with (root / "etc" / name).open("x", encoding="ascii") as stream:
            stream.write(contents)
    (root / "work").mkdir(mode=0o755)
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "--bind", str(stage / "records"), str(root / "work"))
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "-o", "remount,bind,rw,nosuid,nodev,noexec", str(root / "work"))
    os.chroot(root)
    os.chdir("/")
    os.execve("/app/deps/attempt-native-tests", ["attempt-native-tests", FILTERS[case], "--ignored", "--test-threads=1"],
              {"PATH": "/usr/bin", "WOBBEGONG_ATTEMPT_PEER_FIXTURE_ROOT": "/work"})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-binary", type=Path, required=True)
    parser.add_argument("--case", choices=tuple(FILTERS), default="counter")
    parser.add_argument("--keep-staged-apps", action="store_true",
                        help="retain copied binaries for debugging; records are always retained")
    args = parser.parse_args()
    test = args.test_binary.absolute()
    if (test.parent != ROOT / "target/debug/deps"
            or re.fullmatch(r"wobbegong_secure_endpoint-[a-f0-9]+", test.name) is None
            or os.getuid() == 0):
        raise ValueError("explicit current-user own-build libtest required")
    stage = Path(tempfile.mkdtemp(prefix="wbg-attempt-native.", dir=ROOT / "target"))
    references: list[int] = []
    child = None
    try:
        stage.chmod(0o755)
        for directory in (stage / "root", stage / "records", stage / "app", stage / "app/deps"):
            directory.mkdir(mode=0o755)
        # Libtest has a separate bound; admitted fixtures retain the 64 MiB limit.
        _stage_file(test, stage / "app/deps/attempt-native-tests", 128 * 1024 * 1024)
        for name in BINS:
            _stage_file(ROOT / "target/debug" / name, stage / "app" / name)
        for kind in ("user", "mnt", "pid", "net"):
            references.append(os.open(f"/proc/self/ns/{kind}", os.O_RDONLY | os.O_CLOEXEC))
        command = ["/usr/bin/unshare", "--user", "--map-auto", "--map-current-user",
                   "--mount", "--mount-proc", "--pid", "--net", "--fork", "--kill-child",
                   "--setuid", "0", "--setgid", "0", "--propagation", "private", "--",
                   sys.executable, "-B", str(Path(__file__).resolve()), "--owned-namespace",
                   str(stage), str(os.getuid()), str(os.getgid()), *map(str, references), args.case]
        child = subprocess.Popen(command, env={"PATH": "/usr/bin"}, cwd="/",
                                 stdin=subprocess.DEVNULL, close_fds=True,
                                 pass_fds=references, start_new_session=True)
        return child.wait(timeout=55)
    finally:
        for descriptor in references:
            os.close(descriptor)
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=5)
        # Never remove backing while termination is uncertain (wait can raise).
        if not args.keep_staged_apps:
            _remove_staged_app(stage)
        print(f"Owned fixture records retained: {stage.relative_to(ROOT)}; "
              f"app copies {'retained' if args.keep_staged_apps else 'removed'}", flush=True)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 10 and sys.argv[1] == "--owned-namespace":
            _inner(Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), tuple(map(int, sys.argv[5:9])), sys.argv[9])
        else:
            raise SystemExit(main())
    except Exception as error:
        print(f"Native attempt fixture refused ({type(error).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
