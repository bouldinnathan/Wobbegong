#!/usr/bin/env python3
"""Own-build encrypted broker/worker/PAM join in a private synthetic account root.

No host account database, policy, real pam_unix/helper or credential is mounted.
Public fixture staging is retained. Requires subordinate ID namespace support.
"""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

if __package__:
    from . import run_native_pam_tests as pam
    from .native_profile_launcher_namespace import _mapping, _private_mounts
else:
    import run_native_pam_tests as pam
    from native_profile_launcher_namespace import _mapping, _private_mounts

CASES = ("normal", "wrong-password", "wrong-user", "wrong-policy", "account-denied",
         "no-prompt", "cancel-ready", "repeat", "cancel-blocked", "deadline-blocked", "broker-death",
         "broker-threaded-entry", "broker-threaded-poll", "broker-tamper-ready",
         "broker-tamper-reaped", "broker-repeat-entry", "broker-expired-entry")
SENTINEL = b"wobbegong-owned-authentication-v1\n"
require = pam.require


def validate_inputs(binary: Path, worker: Path, helper: Path) -> None:
    build = (pam.REPO / "target/debug").resolve()
    require(binary.parent == build / "deps" and re.fullmatch(r"native_authentication_process-[0-9a-f]{16}", binary.name) is not None)
    require(worker == build / "wobbegong-native-authentication-worker")
    require(helper == build / "wobbegong-client-exec-evidence")


def child(stage: Path, uid: int, gid: int, case: str, namespaces: list[str]) -> None:
    require(os.getpid() == 1 and os.getuid() == 0 and os.getgid() == 0 and case in CASES)
    require(len(namespaces) == 4)
    for kind, original in zip(("user", "mnt", "pid", "net"), namespaces):
        require(os.readlink(f"/proc/self/ns/{kind}") != original)
    for name, identity in (("uid", uid), ("gid", gid)):
        with open(f"/proc/self/{name}_map", encoding="ascii") as stream:
            _mapping(stream.read(1025), identity)
    with open("/proc/self/mountinfo", encoding="ascii") as stream:
        _private_mounts(stream.read(2 * 1024 * 1024 + 1))
    root = stage / "root"
    require(stage.parent == Path("/tmp") and re.fullmatch(r"wobbegong-authentication\.[A-Za-z0-9_]+", stage.name) is not None)
    for path in (stage, root):
        info = path.lstat()
        require(path.resolve() == path and stat.S_ISDIR(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700)
    require((root / "synthetic-authentication-root").read_bytes() == SENTINEL)
    require(not (root / "etc/passwd").exists() and not (root / "etc/shadow").exists())
    # Every target is below the exact checked owned stage. No links or broad chown.
    items = list(root.rglob("*"))
    require(len(items) <= 512)
    for path in [root, *items]:
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode) and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)))
        os.chown(path, 0, 0)
    root.chmod(0o755)
    # The helper is a public dummy ELF, never called by the synthetic PAM module.
    (root / "usr/bin/unix_chkpwd").chmod(0o4755)
    username = {"account-denied": "accountdeny", "no-prompt": "noprompt",
                "cancel-blocked": "authstall", "deadline-blocked": "authstall", "broker-death": "authstall"}.get(case, "fixture")
    (root / "etc/passwd").write_text(f"{username}:x:{uid}:{gid}:public fixture:/:/not-installed\n", encoding="ascii")
    (root / "etc/group").write_text(f"fixture:x:{gid}:\n", encoding="ascii")
    (root / "etc/nsswitch.conf").write_text("passwd: files\ngroup: files\n", encoding="ascii")
    (root / "pam-events").write_bytes(b"")
    os.chown(root / "pam-events", uid, gid)
    (root / "pam-events").chmod(0o600)
    pam.capture(["/usr/bin/mount", "-t", "proc", "-o", "nosuid,nodev,noexec", "proc", str(root / "proc")], 5)
    null = root / "dev/null"
    null.touch(mode=0o600, exist_ok=False)
    pam.capture(["/usr/bin/mount", "--bind", "/dev/null", str(null)], 5)
    os.chroot(root)
    os.chdir("/")
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    os.execve("/test", ["/test", case], pam.ENV)


def run(binary: Path, worker: Path, helper: Path, case: str) -> None:
    require(os.getuid() != 0 and sys.platform == "linux" and case in CASES)
    validate_inputs(binary, worker, helper)
    stage = Path(tempfile.mkdtemp(prefix="wobbegong-authentication.", dir="/tmp"))
    root = stage / "root"
    root.mkdir(mode=0o700)
    for directory in ("etc/pam.d", "usr/lib/security", "usr/bin", "proc", "dev"):
        (root / directory).mkdir(parents=True, mode=0o755, exist_ok=True)
    module = root / "usr/lib/security/pam_unix.so"
    pam.capture(["/usr/bin/gcc", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-Wl,-z,relro,-z,now", "-o", str(module),
                 str(pam.REPO / "testing/native_pam_transaction/module.c"), "-lpam"], 20)
    module.chmod(0o700)
    inputs = set(pam.libraries(pam.capture(["/usr/bin/ldd", str(module)], 10)))
    module.chmod(0o644)
    total = module.stat().st_size
    for source, name in ((binary, "test"), (worker, "worker"), (helper, "exec-helper"), (helper, "usr/bin/unix_chkpwd")):
        require(total + source.stat().st_size <= pam.TOTAL_LIMIT)
        total += pam.copy_regular(source, root / name, 0o555, public=False)
        inputs.update(pam.libraries(pam.capture(["/usr/bin/ldd", str(source)], 10)))
    for path in sorted(inputs):
        require(total + path.stat().st_size <= pam.TOTAL_LIMIT)
        total += pam.copy_regular(path, root / path.relative_to("/"), 0o555, public=True)
    (root / "synthetic-authentication-root").write_bytes(SENTINEL)
    (root / "etc/pam.d/wobbegong-local-auth-v1").write_bytes(pam.POLICY)
    (root / "etc/pam.d/wobbegong-local-auth-v1").chmod(0o644)
    namespaces = [os.readlink(f"/proc/self/ns/{kind}") for kind in ("user", "mnt", "pid", "net")]
    output = pam.capture(["/usr/bin/unshare", "--user", "--map-auto", "--map-current-user",
                          "--mount", "--mount-proc", "--pid", "--net", "--fork", "--kill-child",
                          "--propagation", "private", "--setuid", "0", "--setgid", "0",
                          "/usr/bin/python3", "-B", str(Path(__file__).resolve()), "--namespace-child",
                          str(stage), str(os.getuid()), str(os.getgid()), case, *namespaces], 20)
    require(output == b"owned authentication case passed; no owned child left\n")
    print(f"{case}: synthetic authentication checks passed; owned-process cleanup confirmed")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-binary", type=Path)
    parser.add_argument("--worker", type=Path)
    parser.add_argument("--exec-helper", type=Path)
    parser.add_argument("--case", choices=CASES, default="normal")
    parser.add_argument("--namespace-child", nargs=8, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.namespace_child:
        require(not any((args.test_binary, args.worker, args.exec_helper)))
        stage, uid, gid, case, *namespaces = args.namespace_child
        child(Path(stage), int(uid), int(gid), case, namespaces)
    else:
        require(all((args.test_binary, args.worker, args.exec_helper)))
        run(args.test_binary.absolute(), args.worker.absolute(), args.exec_helper.absolute(), args.case)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError):
        print("synthetic authentication join refused; no acceptance claimed", file=sys.stderr)
        raise SystemExit(1) from None
