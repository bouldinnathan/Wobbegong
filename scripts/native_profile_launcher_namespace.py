"""Fixed, source-only private-root stage; never mount over ambient service paths."""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import subprocess
import sys

SOURCE = "wobbegong-native-parent"
MAX_MOUNTINFO = 2 * 1024 * 1024
PHASE = "namespace"


def _mapping(text: str, current: int) -> None:
    if not 0 < current < 2**31 or len(text) > 1024:
        raise ValueError("mapping refused")
    rows = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) != 3 or not all(re.fullmatch(r"[0-9]+", s) for s in fields):
            raise ValueError("mapping refused")
        inner, outer, count = map(int, fields)
        if not 0 < count <= 2**31 or max(inner, outer) + count > 2**32 or outer == 0:
            raise ValueError("mapping refused")
        rows.append((inner, outer, count))
    if not 2 <= len(rows) <= 3 or (current, current, 1) not in rows:
        raise ValueError("mapping refused")
    if sum(inner == 0 and outer > 0 for inner, outer, _ in rows) != 1:
        raise ValueError("mapping refused")
    for i, (inner, outer, count) in enumerate(rows):
        for other, mapped, size in rows[i + 1:]:
            if max(inner, other) < min(inner + count, other + size):
                raise ValueError("mapping overlap")
            if max(outer, mapped) < min(outer + count, mapped + size):
                raise ValueError("mapping overlap")


def _private_mounts(text: str) -> None:
    lines = text.splitlines()
    if not lines or len(text) > MAX_MOUNTINFO or len(lines) > 4096:
        raise ValueError("mount observation refused")
    for line in lines:
        halves = line.split(" - ")
        if len(halves) != 2 or len(halves[0].split()) < 6 or len(halves[1].split()) != 3:
            raise ValueError("mount observation refused")
        if any(s.startswith(("shared:", "master:", "propagate_from:"))
               for s in halves[0].split()[6:]):
            raise ValueError("mount propagation refused")


def _validate(uid: int, gid: int, references: tuple[int, ...]) -> None:
    if os.getpid() != 1 or os.getuid() != 0 or os.getgid() != 0:
        raise ValueError("private namespace init required")
    if len(references) != 4 or len(set(references)) != 4 or any(fd < 3 for fd in references):
        raise ValueError("namespace references refused")
    try:
        for kind, fd in zip(("user", "mnt", "pid", "net"), references):
            current = os.stat(f"/proc/self/ns/{kind}")
            previous = os.fstat(fd)
            if (current.st_dev != previous.st_dev or current.st_ino == previous.st_ino
                    or os.readlink(f"/proc/self/fd/{fd}") != f"{kind}:[{previous.st_ino}]"):
                raise ValueError("private namespace required")
    finally:
        for fd in references:
            os.close(fd)
    for kind, identity in (("uid", uid), ("gid", gid)):
        with open(f"/proc/self/{kind}_map", encoding="ascii") as stream:
            _mapping(stream.read(1025), identity)
    with open("/proc/self/mountinfo", encoding="ascii") as stream:
        _private_mounts(stream.read(MAX_MOUNTINFO + 1))


def _command(*arguments: str) -> None:
    result = subprocess.run(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, close_fds=True, env={"PATH": "/usr/bin"}, cwd="/", timeout=5)
    if result.returncode:
        raise ValueError("private filesystem operation refused")


def _bind(source: Path, destination: Path) -> None:
    if source.is_dir():
        destination.mkdir(mode=0o755, parents=True, exist_ok=True)
    else:
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        destination.touch(mode=0o644, exist_ok=False)
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "--bind", str(source), str(destination))
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "-o", "remount,bind,ro,nosuid",
             str(destination))


def _fresh_ledger(path: Path, uid: int) -> None:
    info = path.lstat()
    if (not path.is_absolute() or path.resolve() != path or path.parent.name != "target"
            or not re.fullmatch(r"wbg-parent-counter\.[A-Za-z0-9_]+", path.name)
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != 0o755 or any(path.iterdir())):
        raise ValueError("fresh counter directory refused")


def _authentication_root(stage: Path, root: Path, ledger: Path, uid: int, gid: int) -> None:
    global PHASE
    PHASE = "namespace-artifacts"
    # A read-only public library view, with root-owned exact policy ancestors.
    # No overlay privilege or host account/policy selection is needed. Ordinary
    # library symlinks are not accepted by the independently checked PAM paths.
    _bind(Path("/usr"), root / "hostusr")
    upper = root / "usr"
    upper.mkdir(mode=0o755)
    for name in ("bin", "lib", "lib/security"):
        (upper / name).mkdir(mode=0o755)
    for index, entry in enumerate(Path("/usr/lib").iterdir()):
        if index >= 8192:
            raise ValueError("public library view bound")
        if entry.name != "security":
            (upper / "lib" / entry.name).symlink_to(Path("/hostusr/lib") / entry.name)
    for name in ("python3", "dbus-daemon", "setpriv", "prlimit", "false"):
        (upper / "bin" / name).symlink_to(Path("/hostusr/bin") / name)
    (upper / "share").symlink_to("/hostusr/share")
    for source, destination, mode in (
            (stage / "pam-fixture.so", upper / "lib/security/pam_unix.so", 0o644),
            (stage / "wobbegong-client-exec-evidence", upper / "bin/unix_chkpwd", 0o4755)):
        with source.open("rb") as stream, destination.open("xb") as output:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or not 64 <= before.st_size <= 64 * 1024 * 1024:
                raise ValueError("synthetic PAM artifact refused")
            data = stream.read(64 * 1024 * 1024 + 1)
            stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_uid, s.st_gid, s.st_mode,
                               s.st_nlink, s.st_mtime_ns, s.st_ctime_ns)
            if len(data) != before.st_size or data[:4] != b"\x7fELF" or stamp(os.fstat(stream.fileno())) != stamp(before):
                raise ValueError("synthetic PAM artifact changed")
            output.write(data)
        destination.chmod(mode)
    PHASE = "namespace-policy"
    for name in ("usr", "usr/bin", "usr/lib", "usr/lib/security"):
        info = (root / name).lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o022:
            raise ValueError("private policy ancestry refused")
    (root / "etc/pam.d").mkdir(mode=0o755, parents=True)
    with (root / "etc/pam.d/wobbegong-local-auth-v1").open("xb") as output:
        output.write(b"auth required /usr/lib/security/pam_unix.so\naccount required /usr/lib/security/pam_unix.so\n")
    with (root / "etc/nsswitch.conf").open("x", encoding="ascii") as output:
        output.write("passwd: files\ngroup: files\nshadow: files\nhosts: files\n")
    with (root / "native-parent-authentication-fixture").open("xb") as output:
        output.write(b"wobbegong-native-ceremony-v1\n")
    (root / "native-parent-authentication-fixture").chmod(0o444)
    (root / "pam-events").touch(mode=0o600)
    os.chown(root / "pam-events", uid, gid)
    (root / "run/wobbegong-attempts-v1").mkdir(mode=0o755, parents=True)
    storage = root / "var/lib/wobbegong-attempts-v1"
    storage.mkdir(mode=0o755, parents=True)
    PHASE = "namespace-ledger"
    _fresh_ledger(ledger, uid)
    os.chown(ledger, 0, 0)
    ledger.chmod(0o700)
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "--bind", str(ledger), str(storage))
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "-o", "remount,bind,rw,nosuid,nodev,noexec", str(storage))
    PHASE = "namespace"


def _library_alias(root: Path, name: str) -> str:
    if name == "lib64":
        # Ordinary roots bind /usr; authentication roots retain it at /hostusr.
        # Preserve the host loader layout without exposing mutable host paths.
        for candidate in ("usr/lib64", "hostusr/lib64"):
            if (root / candidate).is_dir():
                return candidate
    return "usr/lib"


def run(stage: Path, uid: int, gid: int, digest: str, case: str, references: tuple[int, ...],
        ledger: Path | None = None) -> None:
    _validate(uid, gid, references)
    info = stage.lstat()
    root = stage / "root"
    root_info = root.lstat()
    if (stage.parent != Path("/tmp") or not re.fullmatch(r"wobbegong-native-parent\.[A-Za-z0-9_]+", stage.name)
            or stage.resolve() != stage or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != 0o755 or not stat.S_ISDIR(root_info.st_mode)
            or root_info.st_uid != uid or any(root.iterdir())
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or case not in ("inspect", "source-lock", "parent-term", "window-close", "authenticated-window-close",
                            "keyboard-close", "authenticated-keyboard-close", "authenticated-unlock-lock")
            or (case == "authenticated-unlock-lock") != (ledger is not None)):
        raise ValueError("private stage refused")
    if ledger is not None:
        _fresh_ledger(ledger, uid)
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "-t", "tmpfs", "-o",
             "size=268435456,nr_inodes=8192,mode=0755,nosuid,nodev", SOURCE, str(root))
    if root.stat().st_uid != 0 or root.stat().st_dev == info.st_dev:
        raise ValueError("private root refused")
    if ledger is None:
        _bind(Path("/usr"), root / "usr")
    else:
        _authentication_root(stage, root, ledger, uid, gid)
    _bind(Path("/proc"), root / "proc")
    _bind(Path("/etc/fonts"), root / "etc/fonts")
    _bind(Path("/etc/ld.so.cache"), root / "etc/ld.so.cache")
    _bind(stage, root / "app")
    if ledger is not None and (stage / "captures").exists():
        captures = stage / "captures"
        info = captures.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != 0o700 or any(captures.iterdir())):
            raise ValueError("private public-frame destination refused")
        (root / "captures").mkdir(mode=0o700)
        _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "--bind", str(captures), str(root / "captures"))
        _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "-o", "remount,bind,rw,nosuid,nodev,noexec", str(root / "captures"))
    for name in ("null", "zero", "random", "urandom"):
        _bind(Path("/dev") / name, root / "dev" / name)
    for name, mode in (("tmp", 0o1777), ("dev/shm", 0o1777), ("run", 0o755), ("run/dbus", 0o755)):
        directory = root / name
        directory.mkdir(mode=mode, parents=True, exist_ok=True)
        directory.chmod(mode)
    for name in ("bin", "sbin", "lib", "lib64"):
        (root / name).symlink_to(_library_alias(root, name) if name.startswith("lib") else f"usr/{name}")
    for name, content in (("passwd", f"root:x:0:0:fixture:/:/bin/false\nfixture:x:{uid}:{gid}:fixture:/run/wbg:/bin/false\n"),
                          ("group", f"root:x:0:\nfixture:x:{gid}:\n")):
        with (root / "etc" / name).open("x", encoding="ascii") as stream:
            stream.write(content)
    runtime = root / "run/wbg"
    runtime.mkdir(mode=0o700)
    os.chown(runtime, uid, gid)
    os.chroot(root)
    os.chdir("/")
    os.execve("/usr/bin/python3", ["python3", "-B", "/app/native_profile_launcher_fixture.py",
              str(uid), str(gid), digest, case], {"PATH": "/usr/bin"})


if __name__ == "__main__":
    try:
        if len(sys.argv) not in (10, 11):
            raise ValueError("entry refused")
        run(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5],
            tuple(map(int, sys.argv[6:10])), Path(sys.argv[10]) if len(sys.argv) == 11 else None)
    except Exception:
        print("WBG_NATIVE_PARENT phase " + PHASE, flush=True)
        raise SystemExit(1) from None
