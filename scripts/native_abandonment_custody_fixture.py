#!/usr/bin/env python3
"""Fixed private-bus wrapper for actual abandonment storage, never installed custody."""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import subprocess
import sys

import run_native_custody_tests as custody

HELPER = ("integration_evidence::first_device::native_custody::lifecycle::profiles::tests::"
          "request_catalogue_tests::journal_requests::delivery_tests::abandonment_tests::"
          "delivery_tests::confirmation_tests::composition_tests::custody_tests::"
          "helper_native_abandonment_custody")
REPEAT_HELPER = HELPER.removesuffix("helper_native_abandonment_custody") + "repeat_tests::helper_native_abandonment_repeat"


def _case_limits(fault: str) -> tuple[str, int, int]:
    if fault in ("custody-repeat", "custody-finish-strong", "custody-finish-weak", "custody-finish-locked", "custody-dispatch"):
        return REPEAT_HELPER, 110, 115
    if fault in ("custody-first", "custody-before-write", "custody-after-write",
                 "custody-outcome", "custody-outcome-drop", "custody-outcome-account"):
        return HELPER, 40, 50
    raise ValueError("fixed private custody case required")


def _root() -> Path:
    socket = Path(os.environ.get("WBG_PEER_SOCKET", ""))
    if (os.getuid() == 0 or os.environ.get("WBG_PEER_FAULT") not in
            ("custody-first", "custody-before-write", "custody-after-write",
             "custody-outcome", "custody-outcome-drop", "custody-outcome-account", "custody-repeat",
             "custody-finish-strong", "custody-finish-weak", "custody-finish-locked", "custody-dispatch")
            or re.fullmatch(r"/work/peer-[0-9]+-[0-9]+/socket", str(socket)) is None
            or socket.resolve() != socket or not stat.S_ISSOCK(socket.lstat().st_mode)):
        raise ValueError("fixed private counter context required")
    root = socket.parent / "custody"
    if not custody._private_directory(root, socket.parent):
        raise ValueError("owned private custody root required")
    return root


def _inner(root: Path) -> int:
    if root != _root() or not custody._validate_child_paths(
            root, root / "tests", root / "runtime", root / "private-marker"):
        raise ValueError("private custody bus required")
    helper, timeout, _ = _case_limits(os.environ.get("WBG_PEER_FAULT", ""))
    service = subprocess.Popen(
        ["/usr/bin/python3", "-B", "/app/native_secret_service_fixture.py", str(root)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not custody._wait_for_secret_service("/usr/bin/gdbus"):
            raise ValueError("private fixture unavailable")
        return subprocess.run(
            ["/app/deps/attempt-native-tests", "--ignored", "--exact", helper, "--nocapture"],
            stdin=subprocess.DEVNULL, timeout=timeout, check=False).returncode
    finally:
        if service.poll() is None:
            service.terminate()
            try:
                service.wait(timeout=2)
            except subprocess.TimeoutExpired:
                service.kill()
                service.wait(timeout=2)


def main() -> int:
    root = _root()
    _, _, timeout = _case_limits(os.environ.get("WBG_PEER_FAULT", ""))
    if len(sys.argv) == 3 and sys.argv[1] == "--inner":
        return _inner(Path(sys.argv[2]))
    if len(sys.argv) != 1 or "DBUS_SESSION_BUS_ADDRESS" in os.environ or any(root.iterdir()):
        raise ValueError("fresh fixed custody context required")
    for name in ("data", "config", "cache", "state", "runtime", "tests"):
        (root / name).mkdir(mode=0o700)
    marker = root / "private-marker"
    with marker.open("x", encoding="ascii") as out:
        out.write(custody.MARKER_TEXT)
    marker.chmod(0o600)
    config = custody._write_bus_config(root)
    environment = custody._private_env(root, root / "tests", True)
    environment["PATH"] = "/usr/bin"
    return subprocess.run(
        ["/usr/bin/dbus-run-session", f"--config-file={config}", "--", "/usr/bin/python3",
         "-B", "/app/native_abandonment_custody_fixture.py", "--inner", str(root)],
        env=environment, stdin=subprocess.DEVNULL, timeout=timeout, check=False).returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"Private abandonment custody refused ({type(error).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
