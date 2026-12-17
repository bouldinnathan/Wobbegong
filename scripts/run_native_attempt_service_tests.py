#!/usr/bin/env python3
"""Run the own-build counter executable only inside a fresh, checked private root."""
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

from native_profile_launcher_namespace import _bind, _command, _validate
from run_native_attempt_composition_tests import _stage_file

ROOT = Path(__file__).resolve().parents[1]
TEST = "tests::native::native_owned_service_matrix"
COMPLETE = "owned standalone attempt service matrix passed; exact children reaped\n"


def validate_stage(stage: Path, uid: int) -> None:
    info = stage.lstat()
    if (stage.parent != ROOT / "target" or stage.resolve() != stage
            or re.fullmatch(r"wbg-attempt-service\.[A-Za-z0-9_]+", stage.name) is None
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != 0o755):
        raise ValueError("owned stage refused")
    for name in ("root", "records"):
        child = stage / name
        current = child.lstat()
        if (not stat.S_ISDIR(current.st_mode) or current.st_uid != uid
                or stat.S_IMODE(current.st_mode) != 0o755 or any(child.iterdir())):
            raise ValueError("fresh private root required")


def accepted_output(output: str) -> bool:
    prefix = f"\nrunning 1 test\ntest {TEST} ... {COMPLETE}ok\n\n"
    return (len(output) <= 16 * 1024 and output.startswith(prefix)
            and re.fullmatch(r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
                             r"[0-9]{1,10} filtered out; finished in [0-9]{1,10}\.[0-9]{1,10}s\n\n",
                             output[len(prefix):]) is not None)


def capture(child: subprocess.Popen) -> tuple[bytes, bytes]:
    outputs = (bytearray(), bytearray())
    end = time.monotonic() + 35
    with selectors.DefaultSelector() as selector:
        for index, stream in enumerate((child.stdout, child.stderr)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, index)
        while selector.get_map():
            if time.monotonic() >= end:
                raise TimeoutError("owned service test deadline")
            for key, _ in selector.select(timeout=0.05):
                block = os.read(key.fd, 4096)
                if not block:
                    selector.unregister(key.fileobj)
                else:
                    outputs[key.data].extend(block)
                    if sum(map(len, outputs)) > 32 * 1024:
                        raise ValueError("owned test output bound")
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("owned service test deadline")
        child.wait(timeout=remaining)
        if time.monotonic() >= end:
            raise TimeoutError("owned service test deadline")
    return bytes(outputs[0]), bytes(outputs[1])


def inner(stage: Path, uid: int, gid: int, references: tuple[int, ...]) -> None:
    _validate(uid, gid, references)
    validate_stage(stage, uid)
    root = stage / "root"
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "-t", "tmpfs", "-o",
             "size=134217728,nr_inodes=4096,mode=0755,nosuid,nodev", "wbg-attempt-service", str(root))
    if root.stat().st_uid != 0 or root.stat().st_dev == stage.stat().st_dev:
        raise ValueError("private root refused")
    for source, name in ((Path("/usr"), "usr"), (Path("/proc"), "proc"),
                         (Path("/etc/ld.so.cache"), "etc/ld.so.cache"), (stage / "app", "app")):
        _bind(source, root / name)
    for name in ("null", "zero", "random", "urandom"):
        _bind(Path("/dev") / name, root / "dev" / name)
    for name in ("bin", "sbin", "lib", "lib64"):
        (root / name).symlink_to("usr/lib" if name.startswith("lib") else f"usr/{name}")
    (root / "run/wobbegong-attempts-v1").mkdir(mode=0o755, parents=True)
    storage = root / "var/lib/wobbegong-attempts-v1"
    storage.mkdir(mode=0o755, parents=True)
    records = stage / "records"
    os.chown(records, 0, 0)
    records.chmod(0o700)
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "--bind", str(records), str(storage))
    _command("/usr/bin/mount", "--no-mtab", "--no-canonicalize", "-o", "remount,bind,rw,nosuid,nodev,noexec", str(storage))
    with (root / "owned-attempt-service-fixture").open("xb") as stream:
        stream.write(b"owned-source-only-v1\n")
    os.chroot(root)
    os.chdir("/")
    os.execve("/app/tests", ["tests", "--ignored", "--exact", TEST, "--nocapture", "--test-threads=1"],
              {"WBG_SERVICE_FIXTURE_UID": str(uid), "WBG_SERVICE_FIXTURE_GID": str(gid)})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-binary", type=Path, required=True)
    args = parser.parse_args()
    test = args.test_binary.absolute()
    if (os.getuid() <= 2 or os.getgid() <= 2 or test.parent != ROOT / "target/debug/deps"
            or re.fullmatch(r"wobbegong_native_attempt_service-[a-f0-9]+", test.name) is None):
        raise ValueError("explicit current-user own-build test binary required")
    stage = Path(tempfile.mkdtemp(prefix="wbg-attempt-service.", dir=ROOT / "target"))
    stage.chmod(0o755)
    for name in ("root", "records", "app"):
        (stage / name).mkdir(mode=0o755)
    _stage_file(test, stage / "app/tests")
    _stage_file(ROOT / "target/debug/wobbegong-native-attempt-service", stage / "app/service")
    references, child = [], None
    try:
        for kind in ("user", "mnt", "pid", "net"):
            references.append(os.open(f"/proc/self/ns/{kind}", os.O_RDONLY | os.O_CLOEXEC))
        command = ["/usr/bin/unshare", "--user", "--map-auto", "--map-current-user", "--mount",
                   "--mount-proc", "--pid", "--net", "--fork", "--kill-child", "--setuid", "0",
                   "--setgid", "0", "--propagation", "private", "--", sys.executable, "-B",
                   str(Path(__file__).resolve()), "--owned-namespace", str(stage), str(os.getuid()),
                   str(os.getgid()), *map(str, references)]
        child = subprocess.Popen(command, env={"PATH": "/usr/bin"}, cwd="/", stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
                                 pass_fds=references, start_new_session=True)
        output, errors = capture(child)
        if child.returncode or errors or not accepted_output(output.decode("utf-8")):
            raise ValueError("actual service matrix refused")
    finally:
        failures = []
        for descriptor in references:
            try:
                os.close(descriptor)
            except OSError:
                failures.append("descriptor")
        if child is not None and child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                failures.append("stop")
            try:
                child.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                failures.append("reap")
        if child is not None:
            for stream in (child.stdout, child.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        failures.append("capture descriptor")
        if failures:
            raise ValueError("owned fixture cleanup refused")
        print("Owned public staging and charged records retained; no host installation.", flush=True)
    print(COMPLETE, end="")
    return 0


if __name__ == "__main__":
    try:
        if len(sys.argv) == 9 and sys.argv[1] == "--owned-namespace":
            inner(Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), tuple(map(int, sys.argv[5:])))
        else:
            raise SystemExit(main())
    except Exception:
        print("Native attempt service fixture refused", file=sys.stderr)
        raise SystemExit(1) from None
