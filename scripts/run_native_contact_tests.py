#!/usr/bin/env python3
"""Run only the composed contact journal tests with a private memory-only service.

The explicit prompt peer must be an authorized local build. This fixed runner
does not supply authentication, human comparison, GTK or installed-keyring evidence.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

import run_native_custody_tests as custody

REPO = Path(__file__).resolve().parent.parent
MARKERS = tuple((f"composed-contact-{name}.ready", b"native-contact-journal-ok\n")
                for name in ("success", "interruption", "late", "reconcile", "abandon-late", "recovered",
                             "preflight", "preflight-fences", "preflight-recovered"))


def _peer(path: Path) -> bool:
    try:
        info = path.lstat()
        return (path.is_absolute() and path.resolve() == path
                and stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o022 and bool(info.st_mode & 0o100)
                and 0 < info.st_size <= custody.MAX_PREBUILT_BYTES)
    except OSError:
        return False


def _command() -> list[str]:
    return ["cargo", "test", "--locked", "--offline", "-p", "wobbegong-secure-endpoint",
            "--features", "native-linux-contact-ceremony-prompt-evidence", "--lib",
            "::native_tests::", "--", "--ignored", "--test-threads=1"]


def _evidence(root: Path, *, fresh: bool) -> bool:
    try:
        if fresh:
            return not any(os.path.lexists(root / "tests" / name) for name, _ in MARKERS)
        return all(custody._read_restart_request(root / "tests" / name, data)
                   for name, data in MARKERS)
    except (OSError, ValueError):
        return False


def _child(root: Path, peer: Path) -> int:
    if (not _peer(peer)
            or not custody._validate_child_paths(root, root / "tests", root / "runtime",
                                                 root / "private-marker")
            or any(os.environ.get(name) != "1" for name in (
                "WOBBEGONG_NATIVE_CUSTODY_FIXTURE", "WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST",
                "WOBBEGONG_RUN_NATIVE_RECOVERY_TEST"))
            or os.environ.get("WOBBEGONG_CONTACT_PROMPT_PEER") != str(peer)
            or not _evidence(root, fresh=True)):
        return custody._fail("NATIVE_CONTACT_PRIVATE_CONTEXT_REFUSED")
    gdbus = custody._which("gdbus")
    if gdbus is None or custody._which("cargo") is None:
        return custody._fail("NATIVE_CONTACT_TOOL_MISSING")
    process = subprocess.Popen(
        [sys.executable, "-B", str(REPO / "scripts/native_secret_service_fixture.py"), str(root)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not custody._wait_for_secret_service(gdbus):
            return custody._fail("NATIVE_CONTACT_FIXTURE_NOT_READY")
        # Inherit the exact private process group. The outer runner owns and
        # terminates the group before reaping its leader, including on timeout.
        result = subprocess.run(_command(), cwd=REPO, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=custody.TIMEOUT)
        if result.returncode or not _evidence(root, fresh=False):
            return custody._fail("NATIVE_CONTACT_EVIDENCE_FAILED")
        print("NATIVE_CONTACT_NINE_GROUPS_OK", flush=True)
        return 0
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prompt-peer", type=Path, required=True,
                        help="absolute path of the authorized own-build prompt peer")
    parser.add_argument("--internal-root", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not _peer(args.prompt_peer):
        return custody._fail("NATIVE_CONTACT_LOCAL_PEER_REFUSED")
    try:
        if args.internal_root is not None:
            return _child(args.internal_root, args.prompt_peer)
        if custody._which("dbus-run-session") is None:
            return custody._fail("NATIVE_CONTACT_TOOL_MISSING")
        with tempfile.TemporaryDirectory(prefix="wobbegong-contact-") as temporary:
            root = Path(temporary).resolve()
            for name in ("data", "config", "cache", "state", "runtime", "tests"):
                (root / name).mkdir(mode=0o700)
            marker = root / "private-marker"
            marker.write_text(custody.MARKER_TEXT, encoding="ascii")
            marker.chmod(0o600)
            config = custody._write_bus_config(root)
            env = custody._private_env(root, root / "tests", True)
            env.update({"WOBBEGONG_RUN_NATIVE_RECOVERY_TEST": "1",
                        "WOBBEGONG_CONTACT_PROMPT_PEER": str(args.prompt_peer)})
            command = ["dbus-run-session", "--config-file=" + str(config), "--",
                       sys.executable, "-B", str(Path(__file__).resolve()),
                       "--internal-root", str(root), "--prompt-peer", str(args.prompt_peer)]
            result = custody._run_private_group(command, env)
            if result or not _evidence(root, fresh=False):
                return custody._fail("NATIVE_CONTACT_RUN_FAILED")
        print("NATIVE_CONTACT_RUN_OK", flush=True)
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return custody._fail("NATIVE_CONTACT_RUN_FAILED")


if __name__ == "__main__":
    raise SystemExit(main())
