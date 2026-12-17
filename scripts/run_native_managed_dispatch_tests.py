#!/usr/bin/env python3
"""Separate own-build native custody/managed-worker evidence; production stays off.

Uses a fresh private keyring/store and an outer disposable PID/mount namespace.
Only the fixed Rust tests and worker are admitted. No arbitrary command, download,
package installation, personal keyring, or runtime agent is accepted. Supplied
digests establish integrity, not publisher authorization. Same-UID interference
and hostile system libraries are outside this prepared-host test's threat model.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

try:
    from scripts import run_native_custody_tests as custody
except ModuleNotFoundError:
    import run_native_custody_tests as custody

TEST_NAME = (custody.ENDPOINT_RECOVERY_TEST
             + "::owned_receive_tests::ack_queue_tests::carrier_dispatch_tests"
             + "::managed_tests::native_managed_dispatch_custody_roundtrip")
MARKER_NAME = "native-managed-dispatch.ready"
MARKER_PAYLOAD = b"native-managed-dispatch-v2:4:8:8\n"
INTERRUPTIONS_TEST_NAME = (TEST_NAME.rsplit("::", 1)[0]
                         + "::interruption_tests::native_managed_dispatch_interruption_cuts")
INTERRUPTIONS_MARKER_NAME = "native-managed-interruptions.ready"
INTERRUPTIONS_MARKER_PAYLOAD = b"native-managed-interruptions-v1:32\n"
PENDING_TEST_NAME = (INTERRUPTIONS_TEST_NAME.rsplit("::", 1)[0]
                     + "::native_managed_dispatch_pending_ipc")
PENDING_MARKER_NAME = "native-managed-pending-ipc.ready"
PENDING_MARKER_PAYLOAD = b"native-managed-pending-ipc-v1:8\n"
READINESS_TEST_NAME = (TEST_NAME.rsplit("::", 1)[0]
                       + "::readiness_tests::native_managed_readiness_replacement")
READINESS_MARKER_NAME = "native-managed-readiness.ready"
READINESS_MARKER_PAYLOAD = b"native-managed-readiness-v1:4\n"
RUNTIME_TEST_NAME = (TEST_NAME.rsplit("::", 1)[0]
                     + "::runtime_loss_tests::native_managed_runtime_loss")
RUNTIME_MARKER_NAME = "native-managed-runtime-loss.ready"
RUNTIME_MARKER_PAYLOAD = b"native-managed-runtime-loss-v1:8\n"
RUNTIME_PROGRESS_NAME = "native-managed-runtime-loss.progress"
RUNTIME_PROGRESS_HEADER = b"native-runtime-loss-progress-v1\n"
RUNTIME_PROGRESS_MAX_BYTES = 1024
FILE_IMPORT_TEST_NAME = (custody.ENDPOINT_RECOVERY_TEST
                        + "::owned_receive_tests::ack_queue_tests::received_ack_tests"
                        + "::file_import_tests::native_file_import_roundtrip")
FILE_IMPORT_MARKER_NAME = "native-file-import.ready"
FILE_IMPORT_MARKER_PAYLOAD = b"native-file-import-v1:4:8:4\n"
FILE_PACKAGE_TEST_NAME = (custody.ENDPOINT_RECOVERY_TEST
                         + "::owned_receive_tests::ack_queue_tests::received_ack_tests"
                         + "::package_tests::native_file_package_roundtrip")
FILE_PACKAGE_MARKER_NAME = "native-file-package.ready"
FILE_PACKAGE_MARKER_PAYLOAD = b"native-file-package-v1:4:8:6\n"
FILE_IO_TEST_NAME = (FILE_PACKAGE_TEST_NAME.rsplit("::", 1)[0]
                    + "::physical_tests::native_file_package_io_roundtrip")
FILE_IO_MARKER_NAME = "native-file-package-io.ready"
FILE_IO_MARKER_PAYLOAD = b"native-file-package-io-v1:4:8:6\n"
FILE_INTENT_TEST_NAME = (TEST_NAME.rsplit("::", 1)[0]
                         + "::persisted_tests::native_file_export_intent_roundtrip")
FILE_INTENT_MARKER_NAME = "native-file-export-intent.ready"
FILE_INTENT_MARKER_PAYLOAD = b"native-file-export-intent-v1:4:8:8\n"
FILE_CRASH_TEST_NAME = (FILE_INTENT_TEST_NAME.rsplit("::", 1)[0]
                        + "::crash_tests::native_prepared_file_crash_roundtrip")
FILE_CRASH_MARKER_NAME = "native-prepared-file-crashes.ready"
FILE_CRASH_MARKER_PAYLOAD = b"native-prepared-file-crashes-v1:8:8:8\n"
FILE_LOSS_TEST_NAME = (FILE_CRASH_TEST_NAME.rsplit("::", 1)[0]
                       + "::loss_tests::native_prepared_file_loss_roundtrip")
FILE_LOSS_MARKER_NAME = "native-prepared-file-loss.ready"
FILE_LOSS_MARKER_PAYLOAD = b"native-prepared-file-loss-v1:40:32\n"
FILE_REJECTION_TEST_NAME = (FILE_IO_TEST_NAME.rsplit("::", 1)[0]
                            + "::rejection_tests::native_file_package_rejections")
FILE_REJECTION_MARKER_NAME = "native-file-package-rejection.ready"
FILE_REJECTION_MARKER_PAYLOAD = b"native-file-package-rejection-v1:48:52:4\n"
FILE_READINESS_TEST_NAME = (FILE_IO_TEST_NAME.rsplit("::", 1)[0]
                            + "::readiness_tests::native_file_readiness_deadlines")
FILE_READINESS_MARKER_NAME = "native-file-readiness-deadline.ready"
FILE_READINESS_MARKER_PAYLOAD = b"native-file-readiness-deadline-v1:20:8:4:32\n"
NAMES = ("endpoint-managed-tests", "carrier-worker")
MAX_BYTES = 64 * 1024 * 1024
STAGE_TIMEOUT = 10 * 60
PENDING_TIMEOUT = 3 * 60
READINESS_TIMEOUT = 5 * 60
RUNTIME_TIMEOUT = 3 * 60
FILE_IMPORT_TIMEOUT = 5 * 60
FILE_PACKAGE_TIMEOUT = 5 * 60
FILE_IO_TIMEOUT = 5 * 60
FILE_INTENT_TIMEOUT = 6 * 60
FILE_CRASH_TIMEOUT = 6 * 60
FILE_LOSS_TIMEOUT = 6 * 60
FILE_REJECTION_TIMEOUT = 6 * 60
FILE_READINESS_TIMEOUT = 6 * 60
# Namespace-stage ceiling; the unchanged shared outer process-group runner also
# enforces custody.TIMEOUT (35 minutes). Per-stage maxima are not additive time
# entitlements, and this extension does not relax that outer cleanup deadline.
RUN_TIMEOUT = (2 * STAGE_TIMEOUT + PENDING_TIMEOUT + READINESS_TIMEOUT + RUNTIME_TIMEOUT
               + FILE_IMPORT_TIMEOUT + FILE_PACKAGE_TIMEOUT + FILE_IO_TIMEOUT + FILE_INTENT_TIMEOUT
               + FILE_CRASH_TIMEOUT + FILE_LOSS_TIMEOUT + FILE_REJECTION_TIMEOUT
               + FILE_READINESS_TIMEOUT + 60)
BWRAP_SHA256 = "7c44fa8e7326e62e81ab3f70ff682bfc0eb3b447b39cf9fbb779a31948364762"
UNSHARE_SHA256 = "1fd26966b5ef37a3021e00059a00afb4ddc3fcee181ba2431001f08a372e5179"
DIGEST_KEYS = ("WOBBEGONG_MANAGED_ENDPOINT_SHA256", "WOBBEGONG_MANAGED_WORKER_SHA256")


def runtime_loss_progress(root: Path) -> tuple[str, ...]:
    """Bounded diagnostic-only prefix; never a success or cleanup certificate.

    Called after the outer runner returns, before private-root disposal. Cleanup
    may itself have failed; even a valid prefix is not proof of process death.
    Same-UID interference and observations after this read remain out of scope.
    """
    try:
        descriptor = os.open(root / "tests" / RUNTIME_PROGRESS_NAME,
                             os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ("MISSING_V1",)
    except OSError:
        return ("UNAVAILABLE_V1",)
    try:
        try:
            before = os.fstat(descriptor)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                    or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                    or not len(RUNTIME_PROGRESS_HEADER) < before.st_size <= RUNTIME_PROGRESS_MAX_BYTES):
                return ("INVALID_V1",)
            chunks: list[bytes] = []
            length = 0
            while length <= RUNTIME_PROGRESS_MAX_BYTES:
                chunk = os.read(descriptor, RUNTIME_PROGRESS_MAX_BYTES + 1 - length)
                if not chunk:
                    break
                chunks.append(chunk)
                length += len(chunk)
            data = b"".join(chunks)
            after = os.fstat(descriptor)
            fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size",
                      "st_mtime_ns", "st_ctime_ns")
            if (len(data) != before.st_size
                    or any(getattr(before, field) != getattr(after, field) for field in fields)):
                return ("INVALID_V1",)
        finally:
            os.close(descriptor)
    except (OSError, ValueError):
        return ("UNAVAILABLE_V1",)
    if not data.startswith(RUNTIME_PROGRESS_HEADER):
        return ("INVALID_V1",)
    tail = data[len(RUNTIME_PROGRESS_HEADER):]
    order = [(8, 0), (8, 1)] + [(case, phase) for case in range(8) for phase in range(10)]
    if not tail or len(tail) % 9 or len(tail) // 9 > len(order):
        return ("INVALID_V1",)
    latest: dict[int, tuple[int, int]] = {}
    for offset in range(0, len(tail), 9):
        row = tail[offset:offset + 9]
        if re.fullmatch(rb"[0-8]:[0-9]:[0-9a-f]{4}\n", row) is None:
            return ("INVALID_V1",)
        case, phase, bits = row[0] - 48, row[2] - 48, int(row[4:8], 16)
        if (case, phase) != order[offset // 9]:
            return ("INVALID_V1",)
        if case == 8:
            if (phase == 0 and bits != 0) or (phase == 1 and bits not in (0, 1, 3)):
                return ("INVALID_V1",)
        else:
            if latest[8] != (1, 3):
                return ("INVALID_V1",)
            if phase == 0:
                if bits != 0 or (case > 0 and latest[case - 1] != (9, 0xfff9)):
                    return ("INVALID_V1",)
            else:
                limit = 0x01ff if phase == 1 else 0x1fff if phase == 2 else 0xffff
                if (bits & ~limit or bits & 7 not in (1, 2, 4)
                        or (bits & (1 << 4) and not bits & (1 << 3))
                        or bool(bits & (1 << 5)) != (bits & 0x18 == 0x18)
                        or (bits & (1 << 6) and not bits & (1 << 5))
                        or (bits & (1 << 7) and not bits & (1 << 6))):
                    return ("INVALID_V1",)
                previous_mask = 0 if phase == 1 else 0x01ff if phase == 2 else 0x1fff if phase == 3 else 0xffff
                if bits & previous_mask != latest[case][1] or (phase >= 5 and bits != 0xfff9):
                    return ("INVALID_V1",)
        latest[case] = (phase, bits)
    return tuple(("BASELINE" if case == 8 else f"CASE_{case}")
                 + f"_PHASE_{phase}_BITS_{bits:04x}"
                 for case, (phase, bits) in latest.items())


def report_runtime_loss_progress(root: Path) -> None:
    for record in runtime_loss_progress(root):
        print("NATIVE_MANAGED_DISPATCH_RUNTIME_LOSS_PROGRESS_" + record, flush=True)


class _ManagedReadinessReplacement(custody._ServiceReplacement):
    """Four fixed first/recovered TERM/KILL cuts; no caller-selected target."""

    REQUESTS = custody._ServiceReplacement.REQUESTS * 2
    ACKS = custody._ServiceReplacement.ACKS * 2


def readiness_preflight(root: Path) -> None:
    for index in range(4):
        if any(os.path.lexists(root / "tests" / f"service-restart-{index}.{suffix}")
               for suffix in ("request", "ready", "pending")):
            raise ValueError("preexisting evidence refused")
        control = root / "runtime" / f"kr-{index}"
        if os.path.lexists(control) or not custody._control_socket_path_fits(control):
            raise ValueError("private control refused")


def readiness_records(root: Path) -> bool:
    for index, (request, ack) in enumerate(zip(_ManagedReadinessReplacement.REQUESTS,
                                              _ManagedReadinessReplacement.ACKS, strict=True)):
        if (not custody._read_restart_request(root / "tests" / f"service-restart-{index}.request", request)
                or not custody._read_restart_request(root / "tests" / f"service-restart-{index}.ready", ack)):
            return False
    return True


def failure_detail(error: Exception) -> str:
    """Closed diagnostic vocabulary; never echo paths, exception text or output."""
    if type(error) is ValueError and len(error.args) == 1 and type(error.args[0]) is str:
        return {
            "private service unavailable": "SERVICE_UNAVAILABLE",
            "private control refused": "CONTROL_REFUSED",
            "prepared tools required": "TOOLS_UNAVAILABLE",
            "private context refused": "CONTEXT_REFUSED",
            "namespace identity refused": "NAMESPACE_REFUSED",
            "preexisting evidence refused": "STALE_EVIDENCE",
            "artifact refused": "ARTIFACT_REFUSED",
            "private inputs refused": "INPUTS_REFUSED",
            "native campaign refused": "CAMPAIGN_REFUSED",
        }.get(error.args[0], "INVALID")
    if isinstance(error, OSError):
        return {errno.EACCES: "ACCESS", errno.EPERM: "PERMISSION", errno.ENOENT: "MISSING",
                errno.EEXIST: "EXISTS", errno.EPIPE: "PIPE"}.get(error.errno, "OS_ERROR")
    if isinstance(error, subprocess.TimeoutExpired):
        return "TIMEOUT"
    return "UNKNOWN"


def validate_artifact(path: Path, digest: str) -> Path:
    if (not path.is_absolute() or path.resolve() != path
            or type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
        raise ValueError("artifact refused")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as source:
            metadata = os.fstat(source.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                    or stat.S_IMODE(metadata.st_mode) != 0o700 or metadata.st_nlink != 1
                    or not 64 <= metadata.st_size <= MAX_BYTES):
                raise ValueError("artifact refused")
            data = source.read(MAX_BYTES + 1)
            if (len(data) != metadata.st_size or data[:4] != b"\x7fELF"
                    or hashlib.sha256(data).hexdigest() != digest):
                raise ValueError("artifact refused")
    except OSError:
        raise ValueError("artifact refused") from None
    return path


def validate_inputs(directory: Path, endpoint_digest: str, worker_digest: str) -> tuple[Path, Path]:
    if (not directory.is_absolute() or not custody._private_directory(directory, directory.parent)
            or stat.S_IMODE(directory.stat().st_mode) != 0o700
            or {path.name for path in directory.iterdir()} != set(NAMES)):
        raise ValueError("private inputs refused")
    return (validate_artifact(directory / NAMES[0], endpoint_digest),
            validate_artifact(directory / NAMES[1], worker_digest))


def private_env(root: Path) -> dict[str, str]:
    env = custody._private_env(root, root / "tests")
    for key in tuple(env):
        if key.startswith("WOBBEGONG_") or key in {
            "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "LD_PRELOAD", "LD_LIBRARY_PATH",
        }:
            env.pop(key)
    env.update({
        "WOBBEGONG_NATIVE_TEST_ROOT": str(root / "tests"),
        "WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST": "1",
        "WOBBEGONG_RUN_NATIVE_CUSTODY_TEST": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    return env


def stage_contract(*, interruptions: bool = False, pending: bool = False,
                   readiness: bool = False, runtime_loss: bool = False,
                   file_import: bool = False, file_package: bool = False,
                   file_io: bool = False, file_intent: bool = False,
                   file_crash: bool = False, file_loss: bool = False,
                   file_rejection: bool = False,
                   file_readiness: bool = False) -> tuple[str, bytes, str]:
    modes = (interruptions, pending, readiness, runtime_loss, file_import, file_package, file_io,
             file_intent, file_crash, file_loss, file_rejection, file_readiness)
    if any(type(mode) is not bool for mode in modes) or sum(modes) > 1:
        raise ValueError("conflicting stages")
    if file_readiness:
        return (FILE_READINESS_MARKER_NAME, FILE_READINESS_MARKER_PAYLOAD,
                "WOBBEGONG_RUN_NATIVE_FILE_READINESS_TEST")
    if file_rejection:
        return (FILE_REJECTION_MARKER_NAME, FILE_REJECTION_MARKER_PAYLOAD,
                "WOBBEGONG_RUN_NATIVE_FILE_REJECTION_TEST")
    if file_loss:
        return (FILE_LOSS_MARKER_NAME, FILE_LOSS_MARKER_PAYLOAD,
                "WOBBEGONG_RUN_NATIVE_PREPARED_FILE_LOSS_TEST")
    if file_crash:
        return (FILE_CRASH_MARKER_NAME, FILE_CRASH_MARKER_PAYLOAD,
                "WOBBEGONG_RUN_NATIVE_PREPARED_FILE_CRASH_TEST")
    if file_intent:
        return (FILE_INTENT_MARKER_NAME, FILE_INTENT_MARKER_PAYLOAD,
                "WOBBEGONG_RUN_NATIVE_FILE_EXPORT_INTENT_TEST")
    if file_io:
        return FILE_IO_MARKER_NAME, FILE_IO_MARKER_PAYLOAD, "WOBBEGONG_RUN_NATIVE_FILE_IO_TEST"
    if file_package:
        return FILE_PACKAGE_MARKER_NAME, FILE_PACKAGE_MARKER_PAYLOAD, "WOBBEGONG_RUN_NATIVE_FILE_PACKAGE_TEST"
    if file_import:
        return FILE_IMPORT_MARKER_NAME, FILE_IMPORT_MARKER_PAYLOAD, "WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST"
    if runtime_loss:
        return RUNTIME_MARKER_NAME, RUNTIME_MARKER_PAYLOAD, "WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST"
    if readiness:
        return READINESS_MARKER_NAME, READINESS_MARKER_PAYLOAD, "WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST"
    if pending:
        return PENDING_MARKER_NAME, PENDING_MARKER_PAYLOAD, "WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST"
    if interruptions:
        return (INTERRUPTIONS_MARKER_NAME, INTERRUPTIONS_MARKER_PAYLOAD,
                "WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST")
    return MARKER_NAME, MARKER_PAYLOAD, "WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST"


def test_environment(root: Path, worker: Path, *, interruptions: bool = False,
                     pending: bool = False, readiness: bool = False,
                     runtime_loss: bool = False, file_import: bool = False,
                     file_package: bool = False, file_io: bool = False,
                     file_intent: bool = False, file_crash: bool = False,
                     file_loss: bool = False, file_rejection: bool = False,
                     file_readiness: bool = False) -> dict[str, str]:
    _, _, key = stage_contract(interruptions=interruptions, pending=pending,
                              readiness=readiness, runtime_loss=runtime_loss, file_import=file_import,
                              file_package=file_package, file_io=file_io, file_intent=file_intent,
                              file_crash=file_crash, file_loss=file_loss,
                              file_rejection=file_rejection, file_readiness=file_readiness)
    env = private_env(root)
    env.update({
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={root / 'bus'}",
        "WOBBEGONG_RUN_NATIVE_RECOVERY_TEST": "1",
        "WOBBEGONG_PROXY_WORKER_ARTIFACT": str(worker),
    })
    env[key] = "1"
    return env


def evidence(root: Path, *, interruptions: bool = False, pending: bool = False,
             readiness: bool = False, runtime_loss: bool = False, file_import: bool = False,
             file_package: bool = False, file_io: bool = False, file_intent: bool = False,
             file_crash: bool = False, file_loss: bool = False,
             file_rejection: bool = False, file_readiness: bool = False) -> bool:
    try:
        name, payload, _ = stage_contract(interruptions=interruptions, pending=pending,
                                          readiness=readiness, runtime_loss=runtime_loss,
                                          file_import=file_import, file_package=file_package,
                                          file_io=file_io, file_intent=file_intent,
                                          file_crash=file_crash, file_loss=file_loss,
                                          file_rejection=file_rejection,
                                          file_readiness=file_readiness)
        return (custody._read_restart_request(root / "tests" / name, payload)
                and (not readiness or readiness_records(root)))
    except (OSError, ValueError):
        return False


def namespace_command(root: Path, endpoint: Path, worker: Path) -> list[str]:
    # Mount setup happens inside unshare before exec. Do not retain ambient
    # namespace capabilities in Python/D-Bus/keyring; GNOME refuses that setup.
    return ["/usr/bin/unshare", "--user", "--map-current-user",
            "--mount", "--propagation", "private", "--pid", "--fork", "--kill-child",
            "--mount-proc", "--", sys.executable, str(Path(__file__).resolve()),
            "--namespace-child", str(root), str(endpoint), str(worker)]


def fixed_tool(path: Path, digest: str) -> bool:
    try:
        metadata = path.lstat()
        return (stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
                and not metadata.st_mode & 0o022 and 64 <= metadata.st_size <= MAX_BYTES
                and hashlib.sha256(path.read_bytes()).hexdigest() == digest)
    except OSError:
        return False


def pre_bus_context(root: Path) -> bool:
    """Validate prepared private state without requiring a not-yet-created bus."""
    paths = [root, *(root / name for name in ("data", "config", "cache", "state", "runtime", "tests"))]
    if any(not custody._private_directory(path, root.parent)
           or stat.S_IMODE(path.stat().st_mode) != 0o700 for path in paths):
        return False
    expected = private_env(root)
    if any(os.environ.get(key) != expected[key] for key in (
            "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR", "WOBBEGONG_NATIVE_TEST_ROOT")):
        return False
    if "DBUS_SESSION_BUS_ADDRESS" in os.environ or os.path.lexists(root / "bus"):
        return False
    try:
        return custody._read_restart_request(root / "private-marker", custody.MARKER_TEXT.encode("ascii"))
    except (OSError, ValueError):
        return False


def child_inputs(root: Path, endpoint: Path, worker: Path, *, before_bus: bool = False) -> None:
    admitted = validate_inputs(endpoint.parent, *(os.environ.get(key) for key in DIGEST_KEYS))
    context = (pre_bus_context(root) if before_bus else custody._validate_child_paths(
        root, root / "tests", root / "runtime", root / "private-marker"))
    if admitted != (endpoint, worker) or not context:
        raise ValueError("private context refused")
    if any(os.path.lexists(root / "tests" / name)
           for name in (MARKER_NAME, INTERRUPTIONS_MARKER_NAME, PENDING_MARKER_NAME,
                        READINESS_MARKER_NAME, RUNTIME_MARKER_NAME, FILE_IMPORT_MARKER_NAME,
                        FILE_PACKAGE_MARKER_NAME, FILE_IO_MARKER_NAME, FILE_INTENT_MARKER_NAME,
                        FILE_CRASH_MARKER_NAME, FILE_LOSS_MARKER_NAME,
                        FILE_REJECTION_MARKER_NAME, FILE_READINESS_MARKER_NAME,
                        RUNTIME_PROGRESS_NAME)):
        raise ValueError("preexisting evidence refused")


def bus_child(root: Path, endpoint: Path, worker: Path) -> int:
    child_inputs(root, endpoint, worker)
    expected_init = [sys.executable, str(Path(__file__).resolve()), "--namespace-child",
                     str(root), str(endpoint), str(worker)]
    # Prevent this internal stage from running in the ordinary host namespace.
    actual = Path("/proc/1/cmdline").read_bytes().split(b"\0")
    if actual != [os.fsencode(arg) for arg in expected_init] + [b""]:
        raise ValueError("namespace identity refused")
    print("NATIVE_MANAGED_DISPATCH_BUS_READY", flush=True)
    daemon, gdbus = shutil.which("gnome-keyring-daemon"), shutil.which("gdbus")
    if daemon is None or gdbus is None:
        raise ValueError("prepared tools required")
    control = root / "runtime" / "keyring"
    control.mkdir(mode=0o700)
    if not custody._control_socket_path_fits(control):
        raise ValueError("private control refused")
    process = None
    replacement = None
    test_process = None
    try:
        daemon_env = private_env(root)
        daemon_env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={root / 'bus'}"
        process = subprocess.Popen(
            [daemon, "--foreground", "--unlock", "--components=secrets",
             f"--control-directory={control}"], env=daemon_env, stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        assert process.stdin is not None
        process.stdin.write(b"wobbegong-disposable-custody-password\n")
        process.stdin.close()
        if not custody._wait_for_secret_service(gdbus):
            status = process.poll()
            label = "RUNNING" if status is None else {0: "ZERO", -9: "KILL", -11: "SEGV"}.get(status, "OTHER_EXIT")
            print("NATIVE_MANAGED_DISPATCH_SERVICE_" + label, flush=True)
            raise ValueError("private service unavailable")
        print("NATIVE_MANAGED_DISPATCH_CUSTODY_READY", flush=True)
        stages = ((TEST_NAME, False, False, False, False, False, False, False, False, False, False, False, False, STAGE_TIMEOUT),
                  (INTERRUPTIONS_TEST_NAME, True, False, False, False, False, False, False, False, False, False, False, False, STAGE_TIMEOUT),
                  (PENDING_TEST_NAME, False, True, False, False, False, False, False, False, False, False, False, False, PENDING_TIMEOUT),
                  (READINESS_TEST_NAME, False, False, True, False, False, False, False, False, False, False, False, False, READINESS_TIMEOUT),
                  (RUNTIME_TEST_NAME, False, False, False, True, False, False, False, False, False, False, False, False, RUNTIME_TIMEOUT),
                  (FILE_IMPORT_TEST_NAME, False, False, False, False, True, False, False, False, False, False, False, False, FILE_IMPORT_TIMEOUT),
                  (FILE_PACKAGE_TEST_NAME, False, False, False, False, False, True, False, False, False, False, False, False, FILE_PACKAGE_TIMEOUT),
                  (FILE_IO_TEST_NAME, False, False, False, False, False, False, True, False, False, False, False, False, FILE_IO_TIMEOUT),
                  (FILE_INTENT_TEST_NAME, False, False, False, False, False, False, False, True, False, False, False, False, FILE_INTENT_TIMEOUT),
                  (FILE_CRASH_TEST_NAME, False, False, False, False, False, False, False, False, True, False, False, False, FILE_CRASH_TIMEOUT),
                  (FILE_LOSS_TEST_NAME, False, False, False, False, False, False, False, False, False, True, False, False, FILE_LOSS_TIMEOUT),
                  (FILE_REJECTION_TEST_NAME, False, False, False, False, False, False, False, False, False, False, True, False, FILE_REJECTION_TIMEOUT),
                  (FILE_READINESS_TEST_NAME, False, False, False, False, False, False, False, False, False, False, False, True, FILE_READINESS_TIMEOUT))
        for index, (selector, interruptions, pending, readiness, runtime_loss, file_import,
                    file_package, file_io, file_intent, file_crash, file_loss, file_rejection,
                    file_readiness, budget) in enumerate(stages):
            suffix = ("FILE_READINESS_" if file_readiness else "FILE_REJECTION_" if file_rejection else "FILE_LOSS_" if file_loss else "FILE_CRASH_" if file_crash else "FILE_INTENT_" if file_intent else "FILE_IO_" if file_io else "FILE_PACKAGE_" if file_package else "FILE_IMPORT_" if file_import else "RUNTIME_LOSS_" if runtime_loss
                      else "READINESS_" if readiness else "PENDING_IPC_" if pending
                      else "INTERRUPTIONS_" if interruptions else "")
            label = "NATIVE_MANAGED_DISPATCH_" + suffix
            # Every current/future record must be absent before its own stage.
            # An earlier test cannot pre-create even byte-exact later evidence.
            future_names = (stage_contract(interruptions=value[1], pending=value[2],
                                            readiness=value[3], runtime_loss=value[4], file_import=value[5],
                                            file_package=value[6], file_io=value[7], file_intent=value[8],
                                            file_crash=value[9], file_loss=value[10],
                                            file_rejection=value[11], file_readiness=value[12])[0]
                            for value in stages[index:])
            if any(os.path.lexists(root / "tests" / name) for name in future_names):
                raise ValueError("preexisting evidence refused")
            if index <= 4 and os.path.lexists(root / "tests" / RUNTIME_PROGRESS_NAME):
                raise ValueError("preexisting evidence refused")
            command = [str(endpoint), "--exact", selector, "--test-threads=1"]
            environment = test_environment(root, worker, interruptions=interruptions,
                                           pending=pending, readiness=readiness, runtime_loss=runtime_loss,
                                           file_import=file_import, file_package=file_package,
                                           file_io=file_io, file_intent=file_intent,
                                           file_crash=file_crash, file_loss=file_loss,
                                           file_rejection=file_rejection,
                                           file_readiness=file_readiness)
            if readiness:
                readiness_preflight(root)
                replacement = _ManagedReadinessReplacement(process, daemon, gdbus, root,
                    root / "tests", root / "runtime", daemon_env=daemon_env)
                replacement._owned_identity()
                test_process = subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                status = replacement.wait(test_process, timeout_seconds=budget)
            else:
                status = subprocess.run(command, env=environment, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=budget).returncode
            if status != 0:
                print(label + ("FAIL" if file_rejection else "TEST_FAILED"), flush=True)
                return 1
            if not evidence(root, interruptions=interruptions, pending=pending,
                            readiness=readiness, runtime_loss=runtime_loss, file_import=file_import,
                            file_package=file_package, file_io=file_io, file_intent=file_intent,
                            file_crash=file_crash, file_loss=file_loss,
                            file_rejection=file_rejection, file_readiness=file_readiness):
                print(label + ("FAIL" if file_rejection else "EVIDENCE_INVALID"), flush=True)
                return 1
            print(label + ("OK" if file_rejection else "EVIDENCE_OK"), flush=True)
        return 0
    finally:
        # Stop the owned test first; even failed child reaping must still close
        # the latest owned daemon. The outer PID namespace contains lost workers.
        try:
            if test_process is not None and test_process.poll() is None:
                test_process.kill()
                test_process.wait(timeout=5)
        finally:
            if replacement is not None:
                replacement.close()
            elif process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def namespace_child(root: Path, endpoint: Path, worker: Path) -> int:
    if os.getpid() != 1:
        raise ValueError("private PID namespace required")
    child_inputs(root, endpoint, worker, before_bus=True)
    print("NATIVE_MANAGED_DISPATCH_NAMESPACE_READY", flush=True)
    dbus = shutil.which("dbus-run-session")
    if dbus is None:
        raise ValueError("prepared tools required")
    # Python remains namespace PID 1, including after dbus/test/worker failure.
    # Its exit removes the namespace's remaining processes, including workers
    # which created their own process groups. This is harness containment only.
    result = subprocess.run(
        [dbus, f"--config-file={root / 'dbus.conf'}", "--", sys.executable,
         str(Path(__file__).resolve()), "--bus-child", str(root), str(endpoint), str(worker)],
        stdin=subprocess.DEVNULL, stdout=None, stderr=subprocess.DEVNULL,
        timeout=RUN_TIMEOUT,
    )
    return result.returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path)
    parser.add_argument("--endpoint-sha256")
    parser.add_argument("--worker-sha256")
    parser.add_argument("--namespace-child", nargs=3, type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--bus-child", nargs=3, type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.namespace_child is not None or args.bus_child is not None:
            if (args.namespace_child is not None and args.bus_child is not None
                    or any(value is not None for value in
                           (args.artifact_dir, args.endpoint_sha256, args.worker_sha256))):
                raise ValueError("conflicting modes")
            handler, values = ((namespace_child, args.namespace_child) if args.namespace_child
                               else (bus_child, args.bus_child))
            return handler(*values)
        if args.artifact_dir is None:
            raise ValueError("explicit own-build inputs required")
        endpoint, worker = validate_inputs(args.artifact_dir, args.endpoint_sha256, args.worker_sha256)
        if (not fixed_tool(Path("/usr/bin/unshare"), UNSHARE_SHA256)
                or not fixed_tool(Path("/usr/bin/bwrap"), BWRAP_SHA256)
                or any(shutil.which(name) is None for name in
                       ("dbus-run-session", "gdbus", "gnome-keyring-daemon"))
                or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
            raise ValueError("prepared tools required")
        with tempfile.TemporaryDirectory(prefix="wbg-managed-") as temporary:
            root = Path(temporary).resolve()
            for name in ("data", "config", "cache", "state", "runtime", "tests"):
                (root / name).mkdir(mode=0o700)
            marker = root / "private-marker"
            marker.write_text(custody.MARKER_TEXT, encoding="ascii")
            marker.chmod(0o600)
            custody._write_bus_config(root)
            env = private_env(root)
            env.update(dict(zip(DIGEST_KEYS, (args.endpoint_sha256, args.worker_sha256), strict=True)))
            result = custody._run_private_group(namespace_command(root, endpoint, worker), env)
            # Fixed diagnostic records survive child panic/timeout until this
            # point. Contents do not grant admission or success; preflights
            # separately refuse preexisting diagnostic files for freshness.
            report_runtime_loss_progress(root)
            # A feature-skipped/zero-test binary, stale marker or failed child
            # cannot pass. Revalidate inputs after the entire namespace exits.
            validate_inputs(args.artifact_dir, args.endpoint_sha256, args.worker_sha256)
            if (result != 0 or not evidence(root) or not evidence(root, interruptions=True)
                    or not evidence(root, pending=True) or not evidence(root, readiness=True)
                    or not evidence(root, runtime_loss=True) or not evidence(root, file_import=True)
                    or not evidence(root, file_package=True) or not evidence(root, file_io=True)
                    or not evidence(root, file_intent=True) or not evidence(root, file_crash=True)
                    or not evidence(root, file_loss=True) or not evidence(root, file_rejection=True)
                    or not evidence(root, file_readiness=True)):
                raise ValueError("native campaign refused")
        print("NATIVE_MANAGED_DISPATCH_RUN_OK")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("NATIVE_MANAGED_DISPATCH_DETAIL_" + failure_detail(error), flush=True)
        print("NATIVE_MANAGED_DISPATCH_FAILED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
