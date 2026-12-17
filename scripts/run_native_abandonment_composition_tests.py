#!/usr/bin/env python3
"""Private abandonment component fixtures; no installed custody/account acceptance."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import signal
import stat

from run_native_attempt_composition_tests import _remove_staged_app, _stage_file
import subprocess
import sys
import tempfile

from native_profile_launcher_namespace import _bind, _command, _validate

ROOT = Path(__file__).resolve().parents[1]
BINS = ("wobbegong-client-abandonment-peer-fixture",
        "wobbegong-authentication-ceremony-host",
        "wobbegong-authentication-prompt-peer-fixture",
        "wobbegong-authentication-abandonment-peer-fixture",
        "wobbegong-native-authentication-worker")
FILTER = "integration_evidence::native_authentication_attempts::peer::encrypted::client_tests::abandonment_composition::fresh_composition_"
FILTERS = {"checked": FILTER + "checked_and_persisted_debit",
           "pending": FILTER + "pending_original_losses",
           "refused": FILTER + "cooldown_and_original_expiry",
           "consent": FILTER + "legacy_account_cannot_consent",
           "retirement": FILTER + "retirement_preserves_original_restrictions",
           "commit-dispatch": FILTER + "commit_original_dispatch",
           "commit-queued": FILTER + "commit_queued_losses",
           "commit-reply": FILTER + "commit_storage_and_reply_losses",
           "commit-substitution": FILTER + "commit_rejects_substituted_replies",
           "custody-first": FILTER.removesuffix("fresh_composition_") + "custody_tests::fresh_composition_custody_first",
           "custody-before-write": FILTER.removesuffix("fresh_composition_") + "custody_tests::fresh_composition_custody_before_write",
           "custody-after-write": FILTER.removesuffix("fresh_composition_") + "custody_tests::fresh_composition_custody_after_write",
           "custody-outcome": FILTER.removesuffix("fresh_composition_") + "custody_tests::fresh_composition_custody_outcome",
           "custody-outcome-drop": FILTER.removesuffix("fresh_composition_") + "custody_tests::fresh_composition_custody_outcome_drop",
           "custody-outcome-account": FILTER.removesuffix("fresh_composition_") + "custody_tests::fresh_composition_custody_outcome_account",
           "custody-repeat": FILTER.removesuffix("fresh_composition_") + "custody_tests::repeat_tests::fresh_composition_custody_repeat",
           "custody-dispatch": FILTER.removesuffix("fresh_composition_") + "custody_tests::repeat_tests::fresh_composition_custody_dispatch",
           "custody-finish-strong": FILTER.removesuffix("fresh_composition_") + "custody_tests::repeat_tests::fresh_composition_custody_finish_strong",
           "custody-finish-weak": FILTER.removesuffix("fresh_composition_") + "custody_tests::repeat_tests::fresh_composition_custody_finish_weak",
           "custody-finish-locked": FILTER.removesuffix("fresh_composition_") + "custody_tests::repeat_tests::fresh_composition_custody_finish_locked"}

OUTCOME_CASES = ("custody-outcome", "custody-outcome-drop", "custody-outcome-account")
OUTCOME_PEER = "wobbegong-client-abandonment-outcome-peer-fixture"
REPEAT_PEER = "wobbegong-client-abandonment-repeat-peer-fixture"
REPEAT_CASES = ("custody-repeat", "custody-finish-strong", "custody-finish-weak", "custody-finish-locked", "custody-dispatch")


def _case_limits(case: str) -> tuple[str | None, int]:
    if case not in FILTERS:
        raise ValueError("owned test group refused")
    # Only the two-operation fixture includes the unchanged real cooldown.
    if case in REPEAT_CASES:
        return REPEAT_PEER, 120
    return (OUTCOME_PEER if case in OUTCOME_CASES else None), 55

CUSTODY_SCRIPTS = ("native_abandonment_custody_fixture.py",
                   "native_secret_service_fixture.py", "run_native_custody_tests.py")


def _stage_script(source: Path, destination: Path) -> None:
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o022 or not 0 < info.st_size <= 128 * 1024):
            raise ValueError("bounded own-source fixture required")
        data = stream.read(128 * 1024 + 1)
        after = os.fstat(stream.fileno())
        if (len(data) != info.st_size or b"\0" in data
                or (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("changed fixture source refused")
    with destination.open("xb") as output:
        output.write(data)
    destination.chmod(0o555)


def _inner(stage: Path, uid: int, gid: int, references: tuple[int, ...], case: str) -> None:
    if case not in FILTERS:
        raise ValueError("owned test group refused")
    _validate(uid, gid, references)
    info = stage.lstat()
    if (stage.parent != ROOT / "target" or stage.resolve() != stage
            or re.fullmatch(r"wbg-abandonment-native\.[A-Za-z0-9_]+", stage.name) is None
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != 0o755):
        raise ValueError("private stage refused")
    root = stage / "root"
    if root.is_symlink() or not root.is_dir() or root.stat().st_uid != uid or any(root.iterdir()):
        raise ValueError("fresh private root required")
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "-t", "tmpfs", "-o",
             "size=134217728,nr_inodes=8192,mode=0755,nosuid,nodev", "wbg-abandonment-native", str(root))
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
    os.execve("/app/deps/attempt-native-tests", ["attempt-native-tests", "--exact", FILTERS[case], "--ignored", "--test-threads=1"],
              {"PATH": "/usr/bin", "WOBBEGONG_ATTEMPT_PEER_FIXTURE_ROOT": "/work"})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-binary", type=Path, required=True)
    parser.add_argument("--case", choices=tuple(FILTERS), default="checked")
    parser.add_argument("--keep-staged-apps", action="store_true",
                        help="retain copied binaries for debugging; records are always retained")
    args = parser.parse_args()
    test = args.test_binary.absolute()
    if (test.parent != ROOT / "target/debug/deps"
            or re.fullmatch(r"wobbegong_secure_endpoint-[a-f0-9]+", test.name) is None
            or os.getuid() == 0):
        raise ValueError("explicit current-user own-build libtest required")
    stage = Path(tempfile.mkdtemp(prefix="wbg-abandonment-native.", dir=ROOT / "target"))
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
        extra_peer, timeout = _case_limits(args.case)
        if extra_peer is not None:
            _stage_file(ROOT / "target/debug" / extra_peer, stage / "app" / extra_peer)
        if args.case in ("custody-first", "custody-before-write", "custody-after-write") + OUTCOME_CASES + REPEAT_CASES:
            for name in CUSTODY_SCRIPTS:
                _stage_script(ROOT / "scripts" / name, stage / "app" / name)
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
        return child.wait(timeout=timeout)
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
        print(f"Native abandonment fixture refused ({type(error).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
