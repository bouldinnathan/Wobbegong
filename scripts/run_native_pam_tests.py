#!/usr/bin/env python3
"""Own-build synthetic Linux PAM evidence, never host policy or human auth.

Builds one public test module, copies public runtime libraries into a fresh
owner-only root, then uses private user/mount/PID/network namespaces and chroot.
No host account database, helper, PAM configuration, logging socket or home is
copied/mounted. Requires a trusted host/toolchain and cooperating same-UID user.
The fixture is retained, not installed or recursively removed.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[1]
TEST = "integration_evidence::native_pam::tests::native_synthetic_pam_transaction_matrix"
SENTINEL = b"wobbegong-owned-synthetic-pam-v1\n"
POLICY = (b"auth required /usr/lib/security/pam_unix.so\n"
          b"account required /usr/lib/security/pam_unix.so\n")
OUTPUT_LIMIT = 64 * 1024
FILE_LIMIT = 64 * 1024 * 1024
TOTAL_LIMIT = 256 * 1024 * 1024
ENV = {"PATH": "/usr/bin", "LC_ALL": "C"}


def require(condition: bool) -> None:
    if not condition:
        raise ValueError("synthetic PAM fixture refused")


def capture(command: list[str], seconds: float) -> bytes:
    """Bound aggregate output/time and kill/reap only our unreaped child group."""
    deadline = time.monotonic() + seconds
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=ENV, close_fds=True,
                             start_new_session=True)
    output = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                require(remaining > 0)
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fileobj.fileno(), 8192)
                    require(time.monotonic() < deadline)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    else:
                        require(len(output) + len(chunk) <= OUTPUT_LIMIT)
                        output.extend(chunk)
            remaining = deadline - time.monotonic()
            require(remaining > 0)
            require(child.wait(timeout=remaining) == 0 and time.monotonic() < deadline)
        return bytes(output)
    finally:
        # Development diagnostic only: keep whatever the child printed.
        if os.environ.get("WOBBEGONG_DIAG_OUTPUT"):
            with open(os.environ["WOBBEGONG_DIAG_OUTPUT"], "wb") as diagnostic:
                diagnostic.write(bytes(output))
        try:
            if child.returncode is None:
                # No poll/reap preceded this signal: this PID/group stays owned.
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait(timeout=2)
        finally:
            child.stdout.close()


def libraries(output: bytes) -> list[Path]:
    paths = []
    for line in output.decode("ascii").splitlines():
        line = line.strip()
        if re.fullmatch(r"linux-vdso\.so\.1 \(0x[0-9a-f]+\)", line):
            continue
        match = re.fullmatch(r"(?:(/?[A-Za-z0-9_./+-]+) => )?(/[A-Za-z0-9_./+-]+) \(0x[0-9a-f]+\)", line)
        require(match is not None)
        names = [match[2]]
        if match[1] and match[1].startswith("/") and match[1] != match[2]:
            names.append(match[1])  # Preserve the ELF interpreter's original path.
        for name in names:
            path = Path(name)
            require(path.is_absolute() and ".." not in path.parts
                    and name.startswith(("/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/")))
            require(path not in paths and len(paths) < 64)
            paths.append(path)
    require(bool(paths))
    return paths


def copy_regular(source: Path, target: Path, mode: int, *, public: bool,
                 max_bytes: int | None = None) -> int:
    """Bound copies; follow explicit public library resolution, never user links."""
    limit = FILE_LIMIT if max_bytes is None else max_bytes
    require(FILE_LIMIT <= limit <= TOTAL_LIMIT)
    if public:
        source = source.resolve(strict=True)
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit
                and before.st_uid == (0 if public else os.getuid())
                and before.st_mode & 0o022 == 0)
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with target.open("xb") as destination:
            count = 0
            while chunk := stream.read(65536):
                count += len(chunk)
                require(count <= before.st_size)
                destination.write(chunk)
        after = os.fstat(stream.fileno())
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                 before.st_ctime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                 after.st_ctime_ns) and count == before.st_size)
    target.chmod(mode)
    return count


def mapping(value: str, outside: int) -> bool:
    return value.split() == ["0", str(outside), "1"] and outside > 0


def namespace_child(root: Path, outside: int, namespaces: list[str]) -> None:
    # Recheck before any mount/chroot, not after touching an ambient directory.
    require(os.getpid() == 1 and os.getuid() == 0 and os.getgid() == 0)
    require(mapping(Path("/proc/self/uid_map").read_text(), outside))
    require(len(namespaces) == 4)
    for kind, original in zip(("user", "mnt", "pid", "net"), namespaces):
        require(os.readlink(f"/proc/self/ns/{kind}") != original)
    metadata = root.lstat()
    require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == 0
            and stat.S_IMODE(metadata.st_mode) == 0o700
            and root.name == "root" and root.parent.name.startswith("wobbegong-pam-native.")
            and root.parent.parent == Path("/tmp"))
    parent = root.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0
            and stat.S_IMODE(parent.st_mode) == 0o700)
    gid_map = Path("/proc/self/gid_map").read_text().split()
    require(len(gid_map) == 3 and gid_map[0] == "0" and gid_map[2] == "1"
            and gid_map[1].isdecimal() and int(gid_map[1]) > 0)
    require((root / "synthetic-pam-root").read_bytes() == SENTINEL)
    require((root / "etc/pam.d/wobbegong-local-auth-v1").read_bytes() == POLICY)
    require(not (root / "etc/passwd").exists() and not (root / "etc/shadow").exists())
    capture(["/usr/bin/mount", "-t", "proc", "-o", "nosuid,nodev,noexec", "proc", str(root / "proc")], 5)
    os.chroot(root)
    os.chdir("/")
    os.execve("/endpoint-test", ["/endpoint-test", TEST, "--exact", "--ignored", "--test-threads=1"],
              {**ENV, "WOBBEGONG_SYNTHETIC_PAM_V1": "1"})


def run(binary: Path) -> None:
    require(os.getuid() != 0 and sys.platform == "linux")
    require(binary.parent == (REPO / "target/debug/deps").resolve()
            and re.fullmatch(r"wobbegong_secure_endpoint-[0-9a-f]{16}", binary.name) is not None)
    staging = Path(tempfile.mkdtemp(prefix="wobbegong-pam-native.", dir="/tmp"))
    root = staging / "root"
    root.mkdir(mode=0o700)
    for path in ("etc/pam.d", "usr/lib/security", "proc"):
        (root / path).mkdir(mode=0o755, parents=True, exist_ok=True)
    module = root / "usr/lib/security/pam_unix.so"
    capture(["/usr/bin/gcc", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
             "-Wl,-z,relro,-z,now", "-o", str(module),
             str(REPO / "testing/native_pam_transaction/module.c"), "-lpam"], 20)
    module.chmod(0o700)
    total = copy_regular(binary, root / "endpoint-test", 0o500, public=False)
    inputs = set(libraries(capture(["/usr/bin/ldd", str(root / "endpoint-test")], 10)))
    inputs.update(libraries(capture(["/usr/bin/ldd", str(module)], 10)))
    module.chmod(0o644)
    for path in sorted(inputs):
        require(total + path.stat().st_size <= TOTAL_LIMIT)
        total += copy_regular(path, root / path.relative_to("/"), 0o555, public=True)
    (root / "synthetic-pam-root").write_bytes(SENTINEL)
    (root / "etc/pam.d/wobbegong-local-auth-v1").write_bytes(POLICY)
    (root / "etc/pam.d/wobbegong-local-auth-v1").chmod(0o644)
    (root / "pam-events").write_bytes(b"")
    (root / "pam-events").chmod(0o600)
    namespaces = [os.readlink(f"/proc/self/ns/{kind}") for kind in ("user", "mnt", "pid", "net")]
    result = capture(["/usr/bin/unshare", "--user", "--map-root-user", "--mount",
                      "--propagation", "private", "--pid", "--fork", "--kill-child",
                      "--net", "--mount-proc", "--", sys.executable, str(Path(__file__).resolve()),
                      "--namespace-child", str(root), str(os.getuid()), *namespaces], 20)
    require(b"1 passed; 0 failed; 0 ignored" in result and TEST.encode() in result)
    print("synthetic PAM transaction matrix passed; owned child reaped; no human authentication")
    print("owned public fixture retained; no host authentication policy changed")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-binary", type=Path)
    parser.add_argument("--namespace-child", nargs=6, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    require(bool(args.test_binary) != bool(args.namespace_child))
    if args.namespace_child:
        root, outside, *namespaces = args.namespace_child
        namespace_child(Path(root), int(outside), namespaces)
    else:
        run(args.test_binary.absolute())
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError):
        print("synthetic PAM fixture refused; no acceptance claimed", file=sys.stderr)
        raise SystemExit(1) from None
