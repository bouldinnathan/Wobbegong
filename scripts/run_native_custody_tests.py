#!/usr/bin/env python3
"""Run the bounded native Secret Service custody evidence test.

This is deliberately a fixed test runner.  It is not a general command
wrapper, and it never changes HOME or accepts commands from its caller.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import os
import pwd
import re
import signal
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from xml.sax.saxutils import escape

TIMEOUT = 35 * 60
READY_TIMEOUT = 15
# Linux sockaddr_un.sun_path is 108 bytes, including the terminal NUL.
# GNOME truncates an overlong pathname, so reject rather than alias a control.
MAX_CONTROL_SOCKET_PATH_BYTES = 107
MARKER_TEXT = "wobbegong-native-custody-private-v1\n"
PREBUILT_NAMES = ("repository-custody-tests", "endpoint-custody-tests")
ENDPOINT_PHASE_BINARY = "endpoint-phase-tests"
ENDPOINT_PHASE_TEST = "integration_evidence::first_device::native_custody::crash_tests::native_endpoint_phase_crash_campaign"
ENDPOINT_PHASE_MARKER = b"endpoint-phase-crashes-v2:42\n"
ENDPOINT_RECOVERY_BINARY = "endpoint-recovery-tests"
ENDPOINT_RECOVERY_TEST = "integration_evidence::first_device::native_custody::recovery_tests"
# Each opt-in campaign runs alone in a fresh runner namespace: its fixed fixture
# IDs may overlap other campaigns. Do not append these to the broad prefix run.
ENDPOINT_RECOVERY_CASES = {
    "native-cli": ("recovery_cli::native_cli_roundtrip",
                   "native-recovery-cli.ready", b"native-recovery-cli-v1\n"),
    "authority-grant": ("native_granted_device_recovers_another_account_device_after_restart",
                        "native-recovery-authority-grant.ready", b"native-recovery-authority-grant-v1\n"),
    "registered-roundtrip": ("native_custodied_recovery_restart_exact_retries_and_retirement",
                             "native-recovery-roundtrip.ready", b"native-recovery-roundtrip-v1\n"),
    "registered-corruption": ("native_custodied_recovery_wrong_root_and_chunks_preserve_pending_and_committed_state",
                              "native-recovery-refusals.ready", b"native-recovery-refusals-v1\n"),
    "registered-interruption": ("interruption_tests::native_recovery_cancellation_cut_matrix",
                                "native-recovery-interruptions.ready", b"native-recovery-interruptions-v1:9\n"),
    "registered-revocation": ("native_recovery_controller_cancellation_and_same_poll_revocation_suppress_output",
                              "native-recovery-publication.ready", b"native-recovery-publication-v1:2\n"),
    "lost-custody": ("fixture_recovery_source_custody_refusal_clears_roles_without_identity_replacement",
                     "native-recovery-custody-refusals.ready", b"native-recovery-custody-refusals-v1\n"),
    "draft-roundtrip": ("owned_dm_tests::draft_commit::native_draft_commit_roundtrip_restart_and_exact_retry",
                        "native-draft-commit-roundtrip.ready", b"native-draft-commit-roundtrip-v1:2\n"),
    "draft-cancellation": ("owned_dm_tests::draft_commit::native_draft_commit_cancellation_cut_matrix",
                           "native-draft-commit-cancellation.ready", b"native-draft-commit-cancellation-v1:8\n"),
    "stored-route-roundtrip": ("owned_dm_tests::stored_routes::native_stored_route_roundtrip_restart_and_reencrypted_retry",
                               "native-stored-route-roundtrip.ready", b"native-stored-route-roundtrip-v1:2\n"),
    "stored-route-cancellation": ("owned_dm_tests::stored_routes::native_stored_route_cancellation_cut_matrix",
                                  "native-stored-route-cancellation.ready", b"native-stored-route-cancellation-v1:8\n"),
    "route-issuance-roundtrip": ("owned_dm_tests::route_issuance::native_route_issuance_roundtrip_restart_and_exact_retry",
                                 "native-route-issuance-roundtrip.ready", b"native-route-issuance-roundtrip-v1:2\n"),
    "route-issuance-cancellation": ("owned_dm_tests::route_issuance::native_route_issuance_cancellation_cut_matrix",
                                    "native-route-issuance-cancellation.ready", b"native-route-issuance-cancellation-v1:8\n"),
}
ENDPOINT_RECOVERY_MARKERS = (
    ("native-recovery-roundtrip.ready", b"native-recovery-roundtrip-v1\n"),
    ("native-recovery-refusals.ready", b"native-recovery-refusals-v1\n"),
    ("native-recovery-interruptions.ready", b"native-recovery-interruptions-v1:9\n"),
    ("native-recovery-publication.ready", b"native-recovery-publication-v1:2\n"),
    ("native-recovered-unlock.ready", b"native-recovered-unlock-v1\n"),
    ("native-recovered-interruptions.ready", b"native-recovered-interruptions-v1:5\n"),
    ("native-recovered-lifecycle.ready", b"native-recovered-lifecycle-v1:9\n"),
    ("native-recovered-publication.ready", b"native-recovered-publication-v1:4\n"),
    ("native-owned-dm-roundtrip.ready", b"native-owned-dm-roundtrip-v1:2\n"),
    ("native-owned-dm-cancellation.ready", b"native-owned-dm-cancellation-v1:8\n"),
    ("native-owned-dm-publication.ready", b"native-owned-dm-publication-v1:2\n"),
    ("native-owned-contact-roundtrip.ready", b"native-owned-contact-roundtrip-v1:2\n"),
    ("native-owned-contact-cancellation.ready", b"native-owned-contact-cancellation-v1:12\n"),
    ("native-owned-contact-publication.ready", b"native-owned-contact-publication-v1:4\n"),
    ("native-owned-prekey-roundtrip.ready", b"native-owned-prekey-roundtrip-v1:2\n"),
    ("native-owned-prekey-cancellation.ready", b"native-owned-prekey-cancellation-v1:12\n"),
    ("native-owned-prekey-publication.ready", b"native-owned-prekey-publication-v1:4\n"),
    ("native-owned-incoming-roundtrip.ready", b"native-owned-incoming-roundtrip-v1:2\n"),
    ("native-owned-incoming-cancellation.ready", b"native-owned-incoming-cancellation-v1:24\n"),
    ("native-owned-incoming-publication.ready", b"native-owned-incoming-publication-v1:4\n"),
    ("native-owned-incoming-crashes.ready", b"native-owned-incoming-crashes-v1:24\n"),
    ("native-owned-incoming-ack-roundtrip.ready", b"native-owned-incoming-ack-roundtrip-v1:2\n"),
    ("native-owned-incoming-ack-cancellation.ready", b"native-owned-incoming-ack-cancellation-v1:16\n"),
    ("native-owned-incoming-ack-publication.ready", b"native-owned-incoming-ack-publication-v1:4\n"),
    ("native-owned-incoming-ack-crashes.ready", b"native-owned-incoming-ack-crashes-v1:16\n"),
    ("native-owned-received-ack-roundtrip.ready", b"native-owned-received-ack-roundtrip-v1:2\n"),
    ("native-owned-received-ack-cancellation.ready", b"native-owned-received-ack-cancellation-v1:16\n"),
    ("native-owned-received-ack-publication.ready", b"native-owned-received-ack-publication-v1:4\n"),
    ("native-owned-received-ack-crashes.ready", b"native-owned-received-ack-crashes-v1:16\n"),
    ("native-carrier-dispatch-roundtrip.ready", b"native-carrier-dispatch-roundtrip-v1:2\n"),
    ("native-carrier-dispatch-dm.ready", b"native-carrier-dispatch-dm-v1:2\n"),
    ("native-carrier-dispatch-controls.ready", b"native-carrier-dispatch-controls-v1:8\n"),
    ("native-carrier-dispatch-interruption.ready", b"native-carrier-dispatch-interruption-v1:8\n"),
    ("native-message-pages.ready", b"native-message-pages-v1:2\n"),
    ("native-message-page-cancellation.ready", b"native-message-page-cancellation-v1:4\n"),
    ("native-message-page-publication.ready", b"native-message-page-publication-v1:2\n"),
    ("native-client-conversation.ready", b"native-client-conversation-v1:2\n"),
    ("native-client-conversation-cancellation.ready", b"native-client-conversation-cancellation-v1:4\n"),
    ("native-client-conversation-publication.ready", b"native-client-conversation-publication-v1:2\n"),
    ("native-client-catalogue.ready", b"native-client-catalogue-v1:2\n"),
)
ENDPOINT_RECOVERY_FIXTURE_MARKERS = (
    ("native-recovery-custody-refusals.ready", b"native-recovery-custody-refusals-v1\n"),
    ("native-recovered-custody-refusals.ready", b"native-recovered-custody-refusals-v1:3\n"),
    ("native-recovered-controller-custody.ready", b"native-recovered-controller-custody-v1:3\n"),
)
# Version-1 diagnostic bit IDs are permanent and independent of marker order.
# Append unused IDs when adding tests; never renumber or reuse an existing ID.
# These are incomplete-group observations, not individual test results or proof
# that a missing group failed. They never authorize a successful runner result.
ENDPOINT_RECOVERY_DIAGNOSTIC_IDS = {
    "native-recovery-roundtrip.ready": 0,
    "native-recovery-refusals.ready": 1,
    "native-recovery-interruptions.ready": 2,
    "native-recovery-publication.ready": 3,
    "native-recovered-unlock.ready": 4,
    "native-recovered-interruptions.ready": 5,
    "native-recovered-lifecycle.ready": 6,
    "native-recovered-publication.ready": 7,
    "native-owned-dm-roundtrip.ready": 8,
    "native-owned-dm-cancellation.ready": 9,
    "native-owned-dm-publication.ready": 10,
    "native-owned-contact-roundtrip.ready": 11,
    "native-owned-contact-cancellation.ready": 12,
    "native-owned-contact-publication.ready": 13,
    "native-owned-prekey-roundtrip.ready": 14,
    "native-owned-prekey-cancellation.ready": 15,
    "native-owned-prekey-publication.ready": 16,
    "native-owned-incoming-roundtrip.ready": 17,
    "native-owned-incoming-cancellation.ready": 18,
    "native-owned-incoming-publication.ready": 19,
    "native-owned-incoming-crashes.ready": 20,
    "native-owned-incoming-ack-roundtrip.ready": 21,
    "native-owned-incoming-ack-cancellation.ready": 22,
    "native-owned-incoming-ack-publication.ready": 23,
    "native-owned-incoming-ack-crashes.ready": 24,
    "native-owned-received-ack-roundtrip.ready": 25,
    "native-owned-received-ack-cancellation.ready": 26,
    "native-owned-received-ack-publication.ready": 27,
    "native-recovery-custody-refusals.ready": 28,
    "native-recovered-custody-refusals.ready": 29,
    "native-recovered-controller-custody.ready": 30,
    "native-owned-received-ack-crashes.ready": 31,
    "native-carrier-dispatch-roundtrip.ready": 32,
    "native-carrier-dispatch-dm.ready": 33,
    "native-carrier-dispatch-controls.ready": 34,
    "native-carrier-dispatch-interruption.ready": 35,
    "native-message-pages.ready": 36,
    "native-message-page-cancellation.ready": 37,
    "native-message-page-publication.ready": 38,
    "native-client-conversation.ready": 39,
    "native-client-conversation-cancellation.ready": 40,
    "native-client-conversation-publication.ready": 41,
    "native-client-catalogue.ready": 42,
}
# Selected campaigns have disjoint permanent IDs; the broad catalogue is unchanged.
ENDPOINT_RECOVERY_CASE_DIAGNOSTIC_IDS = {
    "native-draft-commit-roundtrip.ready": 43,
    "native-draft-commit-cancellation.ready": 44,
    "native-stored-route-roundtrip.ready": 45,
    "native-stored-route-cancellation.ready": 46,
    "native-route-issuance-roundtrip.ready": 47,
    "native-route-issuance-cancellation.ready": 48,
    "native-recovery-roundtrip.ready": 49,
    "native-recovery-refusals.ready": 50,
    "native-recovery-interruptions.ready": 51,
    "native-recovery-publication.ready": 52,
    "native-recovery-custody-refusals.ready": 53,
    "native-recovery-cli.ready": 54,
    "native-recovery-authority-grant.ready": 55,
}
ENDPOINT_RECOVERY_NON_IGNORED_CASES = frozenset({
    "registered-roundtrip", "registered-corruption", "registered-interruption", "registered-revocation",
    "lost-custody", "authority-grant",
})
FIXTURE_CAPACITY_MARKERS = (
    ("ITEMS", "fixture-capacity-items.ready", b"fixture-capacity-items-v1\n"),
    ("SESSIONS", "fixture-capacity-sessions.ready", b"fixture-capacity-sessions-v1\n"),
    ("PENDING", "fixture-capacity-pending.ready", b"fixture-capacity-pending-v1\n"),
)
LOST_CUSTODY_PROGRESS_STEPS = (
    "offer-ready",
    *(f"{mode}-{step}" for mode in ("locked", "unavailable", "missing")
      for step in ("source-ready", "fixture-set", "review-refused", "snapshot-unchanged",
                   "export-refused", "roles-cleared", "fixture-restored", "reopen-exact",
                   "export-applied", "complete")),
)
LOST_CUSTODY_PROGRESS_PAYLOAD = b"lost-custody-progress-v1\n"
SERVICE_CRASH_TEST = "service_crashes::endpoint_service_boundary_crash_campaign"
SERVICE_CRASH_MARKER = b"endpoint-service-crashes-ok\n"


def _service_crash_progress(test_root: Path) -> str:
    """Bounded fixed labels only; never echo paths, exceptions or test output."""
    progress = "UNOBSERVED"
    try:
        for index in range(7):
            for phase in ("started", "barrier-observed", "sigkill-observed", "caller-gone", "reconciled", "complete"):
                if _read_restart_request(test_root / f"endpoint-service-{index:02}" / f"{phase}.ready",
                                         b"service-crash-progress\n"):
                    progress = f"CASE_{index}_{phase.replace('-', '_').upper()}"
    except (OSError, ValueError):
        return "INVALID"
    return progress
MAX_PREBUILT_BYTES = 64 * 1024 * 1024
AMBIENT_KEYS = (
    "GNOME_KEYRING_CONTROL", "SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS",
    "WOBBEGONG_NATIVE_TEST_ROOT", "WOBBEGONG_NATIVE_CUSTODY_FIXTURE",
)


def _which(name: str) -> str | None:
    return shutil.which(name)


def _fail(code: str) -> int:
    print(code)
    return 1


def _private_env(root: Path, test_root: Path, fixture: bool = False) -> dict[str, str]:
    env = os.environ.copy()
    for key in tuple(env):
        if key.startswith(("WOBBEGONG_RUN_", "WOBBEGONG_NATIVE_CRASH_", "WOBBEGONG_NATIVE_FILESYSTEM_", "WOBBEGONG_NATIVE_KEYRING_", "DBUS_STARTER_")):
            env.pop(key, None)
    for key in AMBIENT_KEYS:
        env.pop(key, None)
    runtime = root / "runtime"
    env.update(
        {
            "XDG_DATA_HOME": str(root / "data"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "XDG_CACHE_HOME": str(root / "cache"),
            "XDG_STATE_HOME": str(root / "state"),
            "XDG_RUNTIME_DIR": str(runtime),
            "WOBBEGONG_NATIVE_TEST_ROOT": str(test_root),
            "WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST": "1",
            "WOBBEGONG_RUN_NATIVE_CUSTODY_TEST": "1",
        }
    )
    if fixture:
        env["WOBBEGONG_NATIVE_CUSTODY_FIXTURE"] = "1"
    return env


def _inside(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _private_directory(path: Path, parent: Path) -> bool:
    try:
        metadata = path.lstat()
        return (
            stat.S_ISDIR(metadata.st_mode)
            and metadata.st_uid == os.getuid()
            and metadata.st_mode & 0o777 == 0o700
            and path.resolve() == path
            and _inside(path, parent)
        )
    except OSError:
        return False


def _validate_child_paths(root: Path, test_root: Path, runtime: Path, marker: Path) -> bool:
    expected = {
        "data": root / "data",
        "config": root / "config",
        "cache": root / "cache",
        "state": root / "state",
        "runtime": root / "runtime",
        "tests": root / "tests",
    }
    if not root.is_absolute() or root.resolve() != root or not _private_directory(root, root.parent):
        return False
    if runtime != expected["runtime"] or test_root != expected["tests"] or marker != root / "private-marker":
        return False
    if any(not _private_directory(path, root) for path in expected.values()):
        return False
    if any(
        os.environ.get(key) != str(path)
        for key, path in {
            "XDG_DATA_HOME": expected["data"],
            "XDG_CONFIG_HOME": expected["config"],
            "XDG_CACHE_HOME": expected["cache"],
            "XDG_STATE_HOME": expected["state"],
            "XDG_RUNTIME_DIR": expected["runtime"],
            "WOBBEGONG_NATIVE_TEST_ROOT": expected["tests"],
        }.items()
    ):
        return False
    try:
        marker_stat = marker.lstat()
        if not stat.S_ISREG(marker_stat.st_mode) or marker_stat.st_uid != os.getuid() or marker_stat.st_mode & 0o777 != 0o600 or marker_stat.st_nlink != 1:
            return False
        if marker.resolve() != marker or not _inside(marker, root):
            return False
        if marker.stat().st_size > 128 or marker.read_text(encoding="ascii") != MARKER_TEXT:
            return False
        address = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
        expected_address = f"unix:path={root / 'bus'}"
        bus = root / "bus"
        bus_stat = bus.lstat()
        return (
            (address == expected_address or re.fullmatch(re.escape(expected_address) + r",guid=[0-9a-f]{32}", address) is not None)
            and stat.S_ISSOCK(bus_stat.st_mode)
            and bus_stat.st_uid == os.getuid()
            and bus.resolve() == bus
            and _inside(bus, root)
        )
    except (OSError, UnicodeError):
        return False


def _wait_for_secret_service(gdbus: str) -> bool:
    deadline = time.monotonic() + READY_TIMEOUT
    command = [
        gdbus,
        "call",
        "--session",
        "--dest",
        "org.freedesktop.DBus",
        "--object-path",
        "/org/freedesktop/DBus",
        "--method",
        "org.freedesktop.DBus.NameHasOwner",
        "org.freedesktop.secrets",
    ]
    while time.monotonic() < deadline:
        try:
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            result = None
        if result is not None and result.returncode == 0 and "true" in result.stdout.lower():
            return True
        time.sleep(0.1)
    return False


def _cargo_commands(offline: bool, endpoint_crashes: bool = False, *,
                    endpoint_recovery: bool = False) -> list[list[str]]:
    if endpoint_crashes and endpoint_recovery:
        raise ValueError("conflicting endpoint stages")
    suffix = ["--offline"] if offline else []
    commands = [
        ["cargo", "test", "--locked", "-p", "wobbegong-secure-repository-linux", *suffix, "--", "--test-threads=1"],
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "wobbegong-secure-endpoint",
            "--features",
            "native-linux-integration-evidence",
            "--test",
            "native_custody",
            *suffix,
            "--",
            "--test-threads=1",
        ],
    ]
    if endpoint_crashes:
        commands.append(["cargo", "test", "--locked", "-p", "wobbegong-secure-endpoint",
                         "--features", "native-linux-integration-evidence", "--lib", *suffix,
                         "--", "--test-threads=1", "--exact", ENDPOINT_PHASE_TEST])
    if endpoint_recovery:
        commands.append(["cargo", "test", "--locked", "-p", "wobbegong-secure-endpoint",
                         "--features", "native-linux-integration-evidence", "--lib", *suffix,
                         "--", "--test-threads=1", ENDPOINT_RECOVERY_TEST])
    return commands


def _read_restart_request(path: Path, expected: bytes) -> bool:
    """A bounded fixed marker, never a PID, command, secret or production permit."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise ValueError("invalid restart request") from error
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1
                or metadata.st_size != len(expected) or stream.read(64) != expected):
            raise ValueError("invalid restart request")
    return True


def _recovery_markers(fixture: bool, recovery_case: str | None = None) -> tuple:
    if recovery_case is not None:
        if recovery_case not in ENDPOINT_RECOVERY_CASES:
            raise ValueError("invalid fixed recovery case")
        if recovery_case == "lost-custody" and not fixture:
            raise ValueError("lost-custody case requires the isolated fixture service")
        _, name, payload = ENDPOINT_RECOVERY_CASES[recovery_case]
        return ((name, payload),)
    return ENDPOINT_RECOVERY_MARKERS + (ENDPOINT_RECOVERY_FIXTURE_MARKERS if fixture else ())


def _recovery_failure_progress(test_root: Path, fixture: bool = False, *,
                               recovery_case: str | None = None) -> tuple[str, ...]:
    """Two fixed-width masks only; no paths, payloads, exceptions or raw output.

    Observe bounded completion records after a terminal test-stage result. The
    observations are not an atomic snapshot or a substitute for the exit code.
    A later zero mask cannot undo a prior failure or invalid-record observation.
    """
    try:
        markers = _recovery_markers(fixture, recovery_case)
        if not 0 < len(markers) <= 64:
            return ("UNAVAILABLE_V1",)
        catalogue = (ENDPOINT_RECOVERY_CASE_DIAGNOSTIC_IDS if recovery_case is not None
                     else ENDPOINT_RECOVERY_DIAGNOSTIC_IDS)
        identifiers = [catalogue[name] for name, _ in markers]
        if (any(type(identifier) is not int or not 0 <= identifier < 64 for identifier in identifiers)
                or len(set(identifiers)) != len(identifiers)):
            return ("UNAVAILABLE_V1",)
    except (KeyError, TypeError, ValueError):
        return ("UNAVAILABLE_V1",)
    missing = invalid = 0
    for (name, payload), identifier in zip(markers, identifiers):
        try:
            if not _read_restart_request(test_root / name, payload):
                missing |= 1 << identifier
        except (OSError, ValueError):
            invalid |= 1 << identifier
    return (f"MISSING_V1_{missing:016X}", f"INVALID_V1_{invalid:016X}")


def _fixture_capacity_progress(test_root: Path) -> tuple[str, ...]:
    """Optional fixed refusal observations, never a capacity or success proof.

    No marker means only unobserved: a write or service could have failed.
    Like the group masks, these reads are bounded but not an atomic snapshot.
    """
    statuses = []
    for kind, name, payload in FIXTURE_CAPACITY_MARKERS:
        try:
            status = "OBSERVED" if _read_restart_request(test_root / name, payload) else "UNOBSERVED"
        except (OSError, ValueError):
            status = "UNAVAILABLE"
        statuses.append(f"{kind}_V1_{status}")
    return tuple(statuses)


def _lost_custody_progress(test_root: Path) -> str:
    """Return only a fixed checkpoint mask for the selected fixture case."""
    mask = 0
    for index, step in enumerate(LOST_CUSTODY_PROGRESS_STEPS):
        try:
            if _read_restart_request(
                test_root / f"lost-custody-{step}.ready", LOST_CUSTODY_PROGRESS_PAYLOAD
            ):
                mask |= 1 << index
        except (OSError, ValueError):
            pass
    return f"V1_{mask:08X}"


def _report_recovery_failure_progress(test_root: Path, fixture: bool, *,
                                     recovery_case: str | None = None) -> None:
    prefix = "FIXTURE_CUSTODY_RECOVERY_PROGRESS_" if fixture else "NATIVE_CUSTODY_RECOVERY_PROGRESS_"
    for status in _recovery_failure_progress(test_root, fixture,
            **({"recovery_case": recovery_case} if recovery_case is not None else {})):
        print(prefix + status, flush=True)
    if fixture:
        for status in _fixture_capacity_progress(test_root):
            print("FIXTURE_CUSTODY_CAPACITY_" + status, flush=True)
        if recovery_case == "lost-custody":
            print("FIXTURE_CUSTODY_LOST_CUSTODY_PROGRESS_" + _lost_custody_progress(test_root), flush=True)


def _write_restart_ack(path: Path, payload: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def _dbus_value(gdbus: str, method: str, *args: str) -> str:
    result = subprocess.run(
        [gdbus, "call", "--session", "--timeout", "2", "--dest", "org.freedesktop.DBus",
         "--object-path", "/org/freedesktop/DBus", "--method", "org.freedesktop.DBus." + method, *args],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=3,
    )
    if result.returncode or len(result.stdout) > 512:
        raise ValueError("private bus observation failed")
    return result.stdout.strip()


def _service_identity(gdbus: str) -> tuple[str, int] | None:
    exists = _dbus_value(gdbus, "NameHasOwner", "org.freedesktop.secrets")
    if exists == "(false,)":
        return None
    if exists != "(true,)":
        raise ValueError("invalid private owner observation")
    owner = re.fullmatch(r"\('(:[0-9]+(?:\.[0-9]+)+)',\)",
                         _dbus_value(gdbus, "GetNameOwner", "org.freedesktop.secrets"))
    if owner is None:
        raise ValueError("invalid private owner")
    pid = re.fullmatch(r"\(uint32 ([1-9][0-9]{0,9}),\)",
                      _dbus_value(gdbus, "GetConnectionUnixProcessID", owner[1]))
    if pid is None or int(pid[1]) > 0xffffffff:
        raise ValueError("invalid private owner process")
    return owner[1], int(pid[1])


class _FixtureRecoveryBoundary:
    """Fresh bounded fixture only between accepted baseline and recovery suites.

    Never clears individual items, replaces an ambient service, or resets a
    running recovery test. This owns only the runner-created child; the outer
    private process group remains responsible for final descendant cleanup.
    """

    def __init__(self, process: subprocess.Popen, gdbus: str, root: Path):
        self.process, self.gdbus, self.root = process, gdbus, root
        self._reset_attempted = False

    def reset(self) -> None:
        if self._reset_attempted:
            raise ValueError("fixture recovery boundary refused")
        self._reset_attempted = True
        if (os.environ.get("WOBBEGONG_NATIVE_CUSTODY_FIXTURE") != "1"
                or not _validate_child_paths(self.root, self.root / "tests",
                                             self.root / "runtime", self.root / "private-marker")):
            raise ValueError("fixture recovery boundary refused")
        environment = os.environ.copy()
        previous = _service_identity(self.gdbus)
        if self.process.poll() is not None or previous is None or previous[1] != self.process.pid:
            raise ValueError("fixture recovery boundary refused")
        self.process.terminate()
        # Only genuine TERM completion permits a fresh fixture. KILL is a
        # cleanup fallback, never evidence that this boundary succeeded.
        if self.process.wait(timeout=5) not in (0, -signal.SIGTERM):
            raise ValueError("fixture recovery boundary refused")
        deadline = time.monotonic() + READY_TIMEOUT
        while True:
            current = _service_identity(self.gdbus)
            if time.monotonic() >= deadline or (current is not None and current != previous):
                raise ValueError("fixture recovery boundary refused")
            if current is None:
                break
            time.sleep(0.05)
        self.process = subprocess.Popen(
            [sys.executable, str(Path(__file__).with_name("native_secret_service_fixture.py")), str(self.root)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=environment,
        )
        deadline = time.monotonic() + READY_TIMEOUT
        while True:
            current = _service_identity(self.gdbus)
            if self.process.poll() is not None or time.monotonic() >= deadline:
                raise ValueError("fixture recovery boundary refused")
            if current is not None:
                if current[1] != self.process.pid or current[0] == previous[0]:
                    raise ValueError("fixture recovery boundary refused")
                break
            time.sleep(0.05)

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)


def _control_socket_path_fits(control: Path) -> bool:
    encoded = os.fsencode(control / "control")
    return control.is_absolute() and b"\0" not in encoded and len(encoded) <= MAX_CONTROL_SOCKET_PATH_BYTES


class _ServiceReplacement:
    """Owns only the runner-started foreground daemon; no caller process targets."""

    REQUESTS = (b"replace-term\n", b"replace-kill\n")
    ACKS = (b"replaced-term\n", b"replaced-kill\n")

    def __init__(self, process: subprocess.Popen, daemon: str, gdbus: str,
                 root: Path, test_root: Path, runtime: Path, *,
                 daemon_env: dict[str, str] | None = None):
        self.process, self.daemon, self.gdbus = process, daemon, gdbus
        self.root, self.test_root, self.runtime = root, test_root, runtime
        self.completed = 0
        # Retain the exact private service environment across replacements.
        # The keyring-volume helper constructs its bounded override internally.
        self.daemon_env = dict(os.environ if daemon_env is None else daemon_env)

    def _owned_identity(self) -> tuple[str, int]:
        identity = _service_identity(self.gdbus)
        if self.process.poll() is not None or identity is None or identity[1] != self.process.pid:
            raise ValueError("private service ownership mismatch")
        return identity

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

    def poll(self) -> None:
        if self.completed == len(self.REQUESTS):
            return
        index = self.completed
        request = self.test_root / f"service-restart-{index}.request"
        ack = self.test_root / f"service-restart-{index}.ready"
        if any(os.path.lexists(self.test_root / f"service-restart-{future}.request")
               for future in range(index + 1, len(self.REQUESTS))):
            raise ValueError("out of order private restart")
        if not _read_restart_request(request, self.REQUESTS[index]):
            return
        if os.path.lexists(ack):
            raise ValueError("preexisting private restart acknowledgement")
        # Validate the whole encoded socket path before signalling the owned
        # service. Long names can truncate away the index and alias after KILL.
        control = self.runtime / f"kr-{index}"
        if not _control_socket_path_fits(control):
            raise ValueError("private control path too long")
        previous = self._owned_identity()
        graceful = index % 2 == 0
        if graceful:
            self.process.terminate()
        else:
            self.process.kill()
        # Do not start a replacement until this exact owned child has exited.
        # The graceful case must genuinely exit on TERM; no hidden KILL fallback.
        exit_code = self.process.wait(timeout=5)
        if (graceful and exit_code not in (0, -signal.SIGTERM)) or (not graceful and exit_code != -signal.SIGKILL):
            raise ValueError("unexpected private service termination")
        deadline = time.monotonic() + READY_TIMEOUT
        while True:
            current = _service_identity(self.gdbus)
            if time.monotonic() >= deadline:
                raise ValueError("private service owner did not disappear")
            if current is None:
                break
            time.sleep(0.05)
        control.mkdir(mode=0o700)
        if not _private_directory(control, self.root):
            raise ValueError("invalid replacement control directory")
        self.process = subprocess.Popen(
            [self.daemon, "--foreground", "--unlock", "--components=secrets", f"--control-directory={control}"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=self.daemon_env.copy(),
        )
        assert self.process.stdin is not None
        self.process.stdin.write(b"wobbegong-disposable-custody-password\n")
        self.process.stdin.close()
        deadline = time.monotonic() + READY_TIMEOUT
        while True:
            current = _service_identity(self.gdbus)
            if self.process.poll() is not None or time.monotonic() >= deadline:
                raise ValueError("replacement service unavailable")
            if current is not None:
                if current[1] != self.process.pid or current[0] == previous[0]:
                    raise ValueError("unexpected replacement service owner")
                break
            time.sleep(0.05)
        _write_restart_ack(ack, self.ACKS[index])
        self.completed += 1

    def wait(self, test_process: subprocess.Popen, *, timeout_seconds: int | None = None) -> int:
        limit = TIMEOUT if timeout_seconds is None else timeout_seconds
        deadline = time.monotonic() + limit
        while (result := test_process.poll()) is None:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("private replacement tests", limit)
            self.poll()
            time.sleep(0.05)
        if result == 0:
            if self.completed != len(self.REQUESTS):
                raise ValueError("replacement tests did not execute")
            for index in range(len(self.REQUESTS)):
                if (not _read_restart_request(self.test_root / f"service-restart-{index}.request", self.REQUESTS[index])
                        or not _read_restart_request(self.test_root / f"service-restart-{index}.ready", self.ACKS[index])):
                    raise ValueError("replacement evidence missing")
        return result


def _replacement_failure_label(error: ValueError, completed: int, exit_code: int | None) -> str:
    """Closed diagnostic vocabulary; never echo an exception, PID, owner or path.

    This observation cannot acknowledge a replacement or change failure/cleanup
    semantics. Unknown exception shapes and values remain explicitly unknown.
    """
    reasons = {
        "private service ownership mismatch": "OWNERSHIP",
        "out of order private restart": "ORDER",
        "preexisting private restart acknowledgement": "ACK_EXISTS",
        "unexpected private service termination": "EXIT",
        "private service owner did not disappear": "OWNER_LINGER",
        "invalid replacement control directory": "CONTROL",
        "replacement service unavailable": "START",
        "unexpected replacement service owner": "NEW_OWNER",
        "replacement tests did not execute": "SKIPPED",
        "replacement evidence missing": "MARKER_MISSING",
        "invalid restart request": "MARKER_INVALID",
        "private bus observation failed": "BUS",
        "invalid private owner observation": "OWNER_BOOLEAN",
        "invalid private owner": "OWNER_SHAPE",
        "invalid private owner process": "PID_SHAPE",
        "private control path too long": "CONTROL_LENGTH",
    }
    reason = "UNKNOWN"
    if type(error) is ValueError and len(error.args) == 1 and type(error.args[0]) is str:
        reason = reasons.get(error.args[0], reason)
    step = str(completed) if type(completed) is int and 0 <= completed <= 2 else "X"
    status = "UNKNOWN"
    if exit_code is None:
        status = "PENDING"
    elif type(exit_code) is int:
        status = {0: "ZERO", -signal.SIGTERM: "TERM", -signal.SIGKILL: "KILL",
                  -signal.SIGSEGV: "SEGV", -signal.SIGABRT: "ABRT"}.get(exit_code, "OTHER")
    return f"NATIVE_CUSTODY_REPLACEMENT_DETAIL_V1_{reason}_{step}_{status}"


def _prebuilt_commands(directory: Path, digests: tuple[str, ...], endpoint_crashes: bool = False, *,
                       endpoint_recovery: bool = False) -> list[list[str]]:
    """Check the fixed pair, plus the optional authorized endpoint unit binary.

    Digests are not publisher authorization. Only use this opt-in with trusted
    builds of this checkout; it does not accept downloaded releases or commands.
    Private ownership checks do not defend against hostile same-UID processes.
    """
    if endpoint_crashes and endpoint_recovery:
        raise ValueError("conflicting endpoint stages")
    names = PREBUILT_NAMES + ((ENDPOINT_PHASE_BINARY,) if endpoint_crashes else ()) + (
        (ENDPOINT_RECOVERY_BINARY,) if endpoint_recovery else ())
    if (
        not directory.is_absolute()
        or not _private_directory(directory, directory.parent)
        or len(digests) != len(names)
        or any(re.fullmatch(r"[0-9a-f]{64}", digest) is None for digest in digests)
    ):
        raise ValueError("invalid prebuilt test inputs")
    commands = []
    try:
        for name, expected in zip(names, digests):
            path = directory / name
            metadata = path.lstat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o700
                or metadata.st_nlink != 1
                or not 4 <= metadata.st_size <= MAX_PREBUILT_BYTES
                or path.resolve() != path
            ):
                raise ValueError("invalid prebuilt test inputs")
            digest = hashlib.sha256()
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as source:
                opened = os.fstat(source.fileno())
                if (opened.st_dev, opened.st_ino, opened.st_size) != (
                    metadata.st_dev, metadata.st_ino, metadata.st_size
                ) or source.read(4) != b"\x7fELF":
                    raise ValueError("invalid prebuilt test inputs")
                source.seek(0)
                remaining = metadata.st_size
                while remaining:
                    block = source.read(min(1024 * 1024, remaining))
                    if not block:
                        raise ValueError("invalid prebuilt test inputs")
                    digest.update(block)
                    remaining -= len(block)
                if source.read(1) or digest.hexdigest() != expected:
                    raise ValueError("invalid prebuilt test inputs")
            command = [str(path), "--test-threads=1"]
            if name == ENDPOINT_PHASE_BINARY:
                command.extend(["--exact", ENDPOINT_PHASE_TEST])
            if name == ENDPOINT_RECOVERY_BINARY:
                command.append(ENDPOINT_RECOVERY_TEST)
            commands.append(command)
    except OSError as error:
        raise ValueError("invalid prebuilt test inputs") from error
    return commands


def _test_commands(offline: bool, directory: Path | None, repository_digest: str | None,
                   endpoint_digest: str | None, endpoint_crashes: bool = False,
                   endpoint_phase_digest: str | None = None, *, endpoint_recovery: bool = False,
                   endpoint_recovery_digest: str | None = None,
                   recovery_case: str | None = None) -> list[list[str]]:
    if recovery_case is not None and (not endpoint_recovery or recovery_case not in ENDPOINT_RECOVERY_CASES):
        raise ValueError("invalid fixed recovery case")
    commands = _base_test_commands(offline, directory, repository_digest, endpoint_digest,
                                  endpoint_crashes, endpoint_phase_digest,
                                  endpoint_recovery=endpoint_recovery,
                                  endpoint_recovery_digest=endpoint_recovery_digest)
    if recovery_case is not None:
        if len(commands) != 3 or commands[2][-1] != ENDPOINT_RECOVERY_TEST:
            raise ValueError("invalid recovery command shape")
        if recovery_case == "native-cli":
            if directory is not None:
                raise ValueError("the native CLI case requires building the command on the guest")
            suffix = ["--offline"] if offline else []
            commands[2] = [
                "cargo", "test", "--locked", "-p", "wobbegong-secure-endpoint",
                "--features", "native-device-recovery-cli", "--test", "native_custody",
                *suffix, "--", "--exact", ENDPOINT_RECOVERY_CASES[recovery_case][0],
            ]
            return commands
        selection = ["--exact", ENDPOINT_RECOVERY_TEST + "::" + ENDPOINT_RECOVERY_CASES[recovery_case][0]]
        if recovery_case not in ENDPOINT_RECOVERY_NON_IGNORED_CASES:
            selection.insert(1, "--ignored")
        commands[2][-1:] = selection
    return commands


def _base_test_commands(offline: bool, directory: Path | None, repository_digest: str | None,
                   endpoint_digest: str | None, endpoint_crashes: bool = False,
                   endpoint_phase_digest: str | None = None, *, endpoint_recovery: bool = False,
                   endpoint_recovery_digest: str | None = None) -> list[list[str]]:
    if endpoint_crashes and endpoint_recovery:
        raise ValueError("conflicting endpoint stages")
    if endpoint_recovery_digest is not None and (not endpoint_recovery or directory is None):
        raise ValueError("invalid endpoint recovery inputs")
    if endpoint_phase_digest is not None and (not endpoint_crashes or directory is None):
        raise ValueError("invalid endpoint phase inputs")
    if directory is None and repository_digest is None and endpoint_digest is None:
        return _cargo_commands(offline, endpoint_crashes, endpoint_recovery=endpoint_recovery)
    if directory is None or repository_digest is None or endpoint_digest is None:
        raise ValueError("incomplete prebuilt test inputs")
    if endpoint_crashes:
        if endpoint_phase_digest is None:
            raise ValueError("missing endpoint phase artifact")
        return _prebuilt_commands(directory, (repository_digest, endpoint_digest, endpoint_phase_digest), True)
    if endpoint_recovery:
        if endpoint_recovery_digest is None:
            raise ValueError("missing endpoint recovery artifact")
        return _prebuilt_commands(directory, (repository_digest, endpoint_digest, endpoint_recovery_digest),
                                  endpoint_recovery=True)
    return _prebuilt_commands(directory, (repository_digest, endpoint_digest))


def _wait_unreaped(pid: int, timeout: float) -> None:
    """Observe the private leader's exit without releasing its PID/PGID."""
    deadline = time.monotonic() + timeout
    while True:
        observed = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if observed is not None:
            return
        if time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired("native custody runner", timeout)
        time.sleep(0.05)


def _run_private_group(command: list[str], env: dict[str, str]) -> int:
    # Auto-reaping would defeat the PID reservation used for safe group cleanup.
    # This fixed Linux runner installs no child handler or competing wait thread.
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        return _fail("NATIVE_CUSTODY_INVALID_CHILD_POLICY")
    try:
        process = subprocess.Popen(command, env=env, stdout=None, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            _wait_unreaped(process.pid, TIMEOUT)
        except subprocess.TimeoutExpired:
            return _fail("NATIVE_CUSTODY_RUNNER_TIMEOUT")
        finally:
            # The still-unreaped leader reserves this exact PID/PGID. Terminate
            # descendants before reaping it; never signal the caller's group.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            result_code = process.wait(timeout=5)
        return result_code
    except (OSError, subprocess.TimeoutExpired):
        return _fail("NATIVE_CUSTODY_RUNNER_FAILED")


def _write_bus_config(root: Path) -> Path:
    config = root / "dbus.conf"
    username = escape(pwd.getpwuid(os.getuid()).pw_name, {'"': "&quot;", "'": "&apos;"})
    socket_path = escape(str(root / "bus"), {'"': "&quot;", "'": "&apos;"})
    config.write_text(
        "<?xml version=\"1.0\"?>\n"
        "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\"\n"
        " \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n"
        "<busconfig>\n"
        "  <type>session</type>\n"
        "  <auth>EXTERNAL</auth>\n"
        f"  <listen>unix:path={socket_path}</listen>\n"
        f"  <policy user=\"{username}\">\n"
        "    <allow own=\"*\"/>\n"
        "    <allow send_destination=\"*\"/>\n"
        "    <allow receive_sender=\"*\"/>\n"
        "  </policy>\n"
        "</busconfig>\n",
        encoding="ascii",
    )
    config.chmod(0o600)
    return config


def _child(root: Path, test_root: Path, runtime: Path, marker: Path, offline: bool, fixture: bool = False,
           prebuilt_dir: Path | None = None, repository_digest: str | None = None,
           endpoint_digest: str | None = None, service_replacement: bool = False,
           filesystem_exhaustion: bool = False, endpoint_crashes: bool = False,
           endpoint_phase_digest: str | None = None, service_crashes: bool = False,
           keyring_exhaustion: bool = False, *, endpoint_recovery: bool = False,
           endpoint_recovery_digest: str | None = None,
           recovery_case: str | None = None) -> int:
    if recovery_case is not None and (not endpoint_recovery or recovery_case not in ENDPOINT_RECOVERY_CASES):
        return _fail("NATIVE_CUSTODY_RECOVERY_CASE_INVALID")
    if endpoint_recovery and (service_replacement or filesystem_exhaustion or endpoint_crashes
                              or service_crashes or keyring_exhaustion):
        return _fail("NATIVE_CUSTODY_RECOVERY_MODE_CONFLICT")
    if keyring_exhaustion and (fixture or service_replacement or filesystem_exhaustion
                              or endpoint_crashes or service_crashes):
        return _fail("NATIVE_CUSTODY_KEYRING_MODE_CONFLICT")
    if service_crashes and (not fixture or service_replacement or filesystem_exhaustion or endpoint_crashes):
        return _fail("NATIVE_CUSTODY_SERVICE_CRASH_MODE_CONFLICT")
    if endpoint_crashes and (service_replacement or filesystem_exhaustion):
        return _fail("NATIVE_CUSTODY_ENDPOINT_PHASE_MODE_CONFLICT")
    if service_replacement and filesystem_exhaustion:
        return _fail("NATIVE_CUSTODY_FILESYSTEM_MODE_CONFLICT")
    if fixture and service_replacement:
        return _fail("NATIVE_CUSTODY_REPLACEMENT_MODE_CONFLICT")
    if not _validate_child_paths(root, test_root, runtime, marker):
        return _fail("NATIVE_CUSTODY_INVALID_PRIVATE_CONTEXT")
    try:
        commands = _test_commands(offline, prebuilt_dir, repository_digest, endpoint_digest,
                                  endpoint_crashes, endpoint_phase_digest,
                                  **({"endpoint_recovery": endpoint_recovery,
                                      "endpoint_recovery_digest": endpoint_recovery_digest}
                                     if endpoint_recovery or endpoint_recovery_digest is not None else {}),
                                  **({"recovery_case": recovery_case} if recovery_case is not None else {}))
    except ValueError:
        return _fail("NATIVE_CUSTODY_PREBUILT_INPUTS_INVALID")
    recovery_markers = _recovery_markers(fixture, recovery_case)
    if endpoint_recovery and any(os.path.lexists(test_root / name) for name, _ in recovery_markers):
        return _fail("NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID")
    if endpoint_crashes and os.path.lexists(test_root / "endpoint-phase-complete.ready"):
        return _fail("NATIVE_CUSTODY_ENDPOINT_PHASE_EVIDENCE_INVALID")
    if service_crashes and os.path.lexists(test_root / "endpoint-service-complete.ready"):
        return _fail("FIXTURE_CUSTODY_SERVICE_CRASH_EVIDENCE_INVALID")
    if service_crashes:
        # Reuse the validated integration artifact, not an arbitrary executable
        # or new library feature. The first two stages retain their old scope.
        commands.append([*commands[1], "--exact", SERVICE_CRASH_TEST])
    daemon = _which("gnome-keyring-daemon")
    gdbus = _which("gdbus")
    if (not fixture and daemon is None) or gdbus is None:
        return _fail("NATIVE_CUSTODY_REQUIRED_TOOL_MISSING")
    if keyring_exhaustion:
        # Mount before starting the service, in a child namespace only. Unlike
        # --filesystem-exhaustion this mode runs one fixed keyring campaign,
        # not the two ordinary baseline suites.
        try:
            (root / "filesystem").mkdir(mode=0o700)
            command = ["unshare", "--user", "--map-current-user", "--keep-caps",
                       "--mount", "--propagation", "private", "--", sys.executable,
                       str(Path(__file__).resolve()), "--internal-keyring",
                       "--root", str(root), "--test-root", str(test_root),
                       "--runtime", str(runtime), "--marker", str(marker)]
            if offline:
                command.append("--offline")
            if prebuilt_dir is not None:
                command.extend(["--prebuilt-test-dir", str(prebuilt_dir),
                                "--repository-sha256", repository_digest,
                                "--endpoint-sha256", endpoint_digest])
            with open("/proc/self/ns/user", "rb") as user_ns, open("/proc/self/ns/mnt", "rb") as mount_ns:
                references = (user_ns.fileno(), mount_ns.fileno())
                command.extend(["--namespace-user-fd", str(references[0]),
                                "--namespace-mount-fd", str(references[1])])
                worker = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL, pass_fds=references)
            try:
                return worker.wait(timeout=330)
            finally:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return _fail("NATIVE_CUSTODY_KEYRING_STAGE_FAILED")
    control = runtime / "keyring-control"
    if not fixture and not _control_socket_path_fits(control):
        return _fail("NATIVE_CUSTODY_CONTROL_PATH_TOO_LONG")
    try:
        control.mkdir(mode=0o700)
    except OSError:
        return _fail("NATIVE_CUSTODY_INVALID_PRIVATE_CONTEXT")
    if not _private_directory(control, root):
        return _fail("NATIVE_CUSTODY_INVALID_PRIVATE_CONTEXT")
    process: subprocess.Popen[bytes] | None = None
    replacement: _ServiceReplacement | None = None
    fixture_boundary: _FixtureRecoveryBoundary | None = None
    try:
        daemon_command = (
            [sys.executable, str(Path(__file__).with_name("native_secret_service_fixture.py")), str(root)]
            if fixture
            else [daemon, "--foreground", "--unlock", "--components=secrets", f"--control-directory={control}"]
        )
        process = subprocess.Popen(
            daemon_command,
            stdin=subprocess.DEVNULL if fixture else subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=os.environ.copy(),
        )
        if not fixture:
            assert process.stdin is not None
            process.stdin.write(b"wobbegong-disposable-custody-password\n")
            process.stdin.close()
        if not _wait_for_secret_service(gdbus):
            return _fail("NATIVE_CUSTODY_SECRET_SERVICE_NOT_READY")
        if service_replacement:
            replacement = _ServiceReplacement(process, daemon, gdbus, root, test_root, runtime)
        if fixture and endpoint_recovery:
            fixture_boundary = _FixtureRecoveryBoundary(process, gdbus, root)
        for index, command in enumerate(commands, 1):
            if fixture_boundary is not None and index == 3:
                try:
                    fixture_boundary.reset()
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    return _fail("FIXTURE_CUSTODY_RECOVERY_BOUNDARY_FAILED")
            try:
                # Inherit the private runner process group: the parent always
                # terminates that entire group, including descendants, on exit.
                test_env = os.environ.copy()
                test_env.pop("WOBBEGONG_RUN_NATIVE_REPLACEMENT_TEST", None)
                test_env.pop("WOBBEGONG_RUN_NATIVE_FILESYSTEM_TEST", None)
                test_env.pop("WOBBEGONG_NATIVE_FILESYSTEM_ROOT", None)
                test_env.pop("WOBBEGONG_RUN_NATIVE_KEYRING_TEST", None)
                test_env.pop("WOBBEGONG_NATIVE_KEYRING_ROOT", None)
                test_env.pop("WOBBEGONG_RUN_NATIVE_ENDPOINT_CRASH_TEST", None)
                test_env.pop("WOBBEGONG_RUN_ENDPOINT_SERVICE_CRASH_TEST", None)
                test_env.pop("WOBBEGONG_RUN_NATIVE_RECOVERY_TEST", None)
                for name in tuple(test_env):
                    if name.startswith(("WOBBEGONG_NATIVE_CRASH_PHASE_", "WOBBEGONG_NATIVE_CRASH_INCOMING_",
                                        "WOBBEGONG_NATIVE_CRASH_ACK_", "WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_",
                                        "WOBBEGONG_SERVICE_CRASH_")):
                        test_env.pop(name)
                if endpoint_crashes and index == 3:
                    test_env["WOBBEGONG_RUN_NATIVE_ENDPOINT_CRASH_TEST"] = "1"
                if endpoint_recovery and index == 3:
                    test_env["WOBBEGONG_RUN_NATIVE_RECOVERY_TEST"] = "1"
                if service_crashes and index == 3:
                    test_env["WOBBEGONG_RUN_ENDPOINT_SERVICE_CRASH_TEST"] = "1"
                if replacement is not None and index == 2:
                    test_env["WOBBEGONG_RUN_NATIVE_REPLACEMENT_TEST"] = "1"
                test_process = subprocess.Popen(command, env=test_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=Path(__file__).resolve().parent.parent)
                try:
                    result_code = (replacement.wait(test_process) if replacement is not None and index == 2
                                   else test_process.wait(timeout=TIMEOUT))
                except subprocess.TimeoutExpired:
                    return _fail(f"NATIVE_CUSTODY_STAGE_{index}_TEST_TIMEOUT")
                except ValueError as error:
                    if replacement is not None and index == 2:
                        print(_replacement_failure_label(
                            error, replacement.completed, replacement.process.returncode), flush=True)
                    return _fail("NATIVE_CUSTODY_REPLACEMENT_FAILED")
            except OSError:
                return _fail(f"NATIVE_CUSTODY_STAGE_{index}_FAILED")
            if result_code != 0:
                if endpoint_recovery and index == 3:
                    _report_recovery_failure_progress(test_root, fixture,
                        **({"recovery_case": recovery_case} if recovery_case is not None else {}))
                if service_crashes and index == 3:
                    print("FIXTURE_CUSTODY_SERVICE_CRASH_PROGRESS_" + _service_crash_progress(test_root), flush=True)
                return _fail(f"NATIVE_CUSTODY_STAGE_{index}_TEST_FAILED")
            if endpoint_recovery and index == 3:
                try:
                    completed = all(_read_restart_request(test_root / name, payload)
                                    for name, payload in recovery_markers)
                except (OSError, ValueError):
                    completed = False
                if not completed:
                    _report_recovery_failure_progress(test_root, fixture,
                        **({"recovery_case": recovery_case} if recovery_case is not None else {}))
                    return _fail("NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID")
                label = "FIXTURE_CUSTODY_RECOVERY" if fixture else "NATIVE_CUSTODY_RECOVERY"
                print(label + ("_CASE_OK" if recovery_case is not None else "_OK"), flush=True)
            if endpoint_crashes and index == 3:
                try:
                    completed = _read_restart_request(test_root / "endpoint-phase-complete.ready", ENDPOINT_PHASE_MARKER)
                except (OSError, ValueError):
                    completed = False
                if not completed:
                    return _fail("NATIVE_CUSTODY_ENDPOINT_PHASE_EVIDENCE_INVALID")
                print("NATIVE_CUSTODY_ENDPOINT_PHASES_OK", flush=True)
            if service_crashes and index == 3:
                try:
                    completed = _read_restart_request(test_root / "endpoint-service-complete.ready", SERVICE_CRASH_MARKER)
                except (OSError, ValueError):
                    completed = False
                if not completed:
                    return _fail("FIXTURE_CUSTODY_SERVICE_CRASH_EVIDENCE_INVALID")
                print("FIXTURE_CUSTODY_SERVICE_CRASHES_OK", flush=True)
            if replacement is not None and index == 2:
                print("NATIVE_CUSTODY_REPLACEMENT_OK")
            print("FIXTURE_CUSTODY_STAGE_OK" if fixture else "NATIVE_CUSTODY_STAGE_OK", flush=True)
        if filesystem_exhaustion:
            (root / "filesystem").mkdir(mode=0o700)
            command = [
                "unshare", "--user", "--map-current-user", "--keep-caps", "--mount",
                "--propagation", "private", "--", sys.executable, str(Path(__file__).resolve()),
                "--internal-filesystem", "--root", str(root), "--test-root", str(test_root),
                "--runtime", str(runtime), "--marker", str(marker),
            ]
            if offline:
                command.append("--offline")
            if prebuilt_dir is not None:
                command.extend(["--prebuilt-test-dir", str(prebuilt_dir),
                                "--repository-sha256", repository_digest,
                                "--endpoint-sha256", endpoint_digest])
            # Capture this actual supervisor's namespace identities, not a
            # caller-supplied PID/path. References are closed by both processes
            # before endpoint dispatch; descendants stay in the reserved PGID.
            with open("/proc/self/ns/user", "rb") as user_ns, open("/proc/self/ns/mnt", "rb") as mount_ns:
                references = (user_ns.fileno(), mount_ns.fileno())
                command.extend(["--namespace-user-fd", str(references[0]),
                                "--namespace-mount-fd", str(references[1])])
                worker = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL, pass_fds=references)
            try:
                worker_result = worker.wait(timeout=330)
            except subprocess.TimeoutExpired:
                return _fail("NATIVE_CUSTODY_FILESYSTEM_STAGE_TIMEOUT")
            finally:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=5)
            if worker_result != 0:
                return _fail("NATIVE_CUSTODY_FILESYSTEM_STAGE_FAILED")
            print("FIXTURE_CUSTODY_STAGE_OK" if fixture else "NATIVE_CUSTODY_STAGE_OK", flush=True)
        return 0
    finally:
        if replacement is not None:
            replacement.close()
        elif fixture_boundary is not None:
            fixture_boundary.close()
        elif process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="pass --offline to the fixed Cargo tests")
    parser.add_argument("--fixture", action="store_true", help="use the explicitly requested memory-only test double")
    parser.add_argument("--service-replacement", action="store_true", help="test TERM/KILL replacement of only the runner-owned GNOME Keyring; incompatible with --fixture")
    parser.add_argument("--filesystem-exhaustion", action="store_true", help="extra endpoint stage on a fixed private 8 MiB tmpfs; requires current-user namespaces, no ambient mount")
    parser.add_argument("--keyring-exhaustion", action="store_true", help="standalone fixed GNOME keyring-volume ENOSPC/restart campaign on private 8 MiB tmpfs; no fixture or other fault mode")
    parser.add_argument("--endpoint-crashes", action="store_true", help="extra endpoint unit-test-only phase SIGKILL campaign; incompatible with replacement/filesystem modes")
    parser.add_argument("--endpoint-recovery", action="store_true", help="extra fixed native custodied recovery unit-test stage; incompatible with other fault campaigns")
    parser.add_argument("--recovery-case", choices=tuple(ENDPOINT_RECOVERY_CASES),
                        help="run one fixed recovery test in its own fresh namespace; requires --endpoint-recovery")
    parser.add_argument("--service-crashes", action="store_true", help="extra endpoint storage-boundary SIGKILL stage; requires --fixture, incompatible with other fault campaigns")
    parser.add_argument("--prebuilt-test-dir", type=Path, help="trusted private directory of the fixed locally built pair, plus the explicitly selected endpoint-phase-tests or endpoint-recovery-tests; no target-host compilation is claimed")
    parser.add_argument("--repository-sha256", help="expected SHA-256 of the caller-authorized repository test executable")
    parser.add_argument("--endpoint-sha256", help="expected SHA-256 of the caller-authorized endpoint test executable")
    parser.add_argument("--endpoint-phase-sha256", help="expected SHA-256 of the additional caller-authorized endpoint unit-test executable; requires --endpoint-crashes and prebuilt mode")
    parser.add_argument("--endpoint-recovery-sha256", help="expected SHA-256 of the caller-authorized recovery unit-test executable; requires --endpoint-recovery and prebuilt mode")
    parser.add_argument("--internal-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--internal-filesystem", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--internal-keyring", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--namespace-user-fd", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--namespace-mount-fd", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--root", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--test-root", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--runtime", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--marker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.recovery_case is not None and not args.endpoint_recovery:
        return _fail("NATIVE_CUSTODY_RECOVERY_CASE_INVALID")
    if args.recovery_case == "lost-custody" and not args.fixture:
        return _fail("NATIVE_CUSTODY_RECOVERY_FIXTURE_REQUIRED")
    if args.endpoint_recovery and (args.service_replacement or args.filesystem_exhaustion
                                  or args.keyring_exhaustion or args.endpoint_crashes or args.service_crashes
                                  or args.internal_filesystem or args.internal_keyring):
        return _fail("NATIVE_CUSTODY_RECOVERY_MODE_CONFLICT")
    if args.endpoint_recovery_sha256 is not None and (not args.endpoint_recovery or args.prebuilt_test_dir is None):
        return _fail("NATIVE_CUSTODY_PREBUILT_INPUTS_INVALID")
    if ((args.keyring_exhaustion or args.internal_keyring)
            and (args.fixture or args.service_replacement or args.filesystem_exhaustion
                 or args.endpoint_crashes or args.service_crashes or args.internal_filesystem)):
        return _fail("NATIVE_CUSTODY_KEYRING_MODE_CONFLICT")
    if args.internal_keyring and (args.internal_child or args.keyring_exhaustion):
        return _fail("NATIVE_CUSTODY_INVALID_PRIVATE_CONTEXT")
    if args.service_crashes and (not args.fixture or args.service_replacement
                                or args.filesystem_exhaustion or args.endpoint_crashes or args.internal_filesystem):
        return _fail("NATIVE_CUSTODY_SERVICE_CRASH_MODE_CONFLICT")
    references = (args.namespace_user_fd, args.namespace_mount_fd)
    if args.endpoint_crashes and (args.service_replacement or args.filesystem_exhaustion or args.internal_filesystem):
        return _fail("NATIVE_CUSTODY_ENDPOINT_PHASE_MODE_CONFLICT")
    if args.endpoint_phase_sha256 is not None and (not args.endpoint_crashes or args.prebuilt_test_dir is None):
        return _fail("NATIVE_CUSTODY_PREBUILT_INPUTS_INVALID")
    if not (args.internal_filesystem or args.internal_keyring) and any(fd is not None for fd in references):
        return _fail("NATIVE_CUSTODY_INVALID_PRIVATE_CONTEXT")
    if args.filesystem_exhaustion and args.service_replacement:
        return _fail("NATIVE_CUSTODY_FILESYSTEM_MODE_CONFLICT")
    if args.fixture and args.service_replacement:
        return _fail("NATIVE_CUSTODY_REPLACEMENT_MODE_CONFLICT")
    if args.internal_child and args.internal_filesystem:
        return _fail("NATIVE_CUSTODY_INVALID_PRIVATE_CONTEXT")
    if args.internal_keyring:
        if (not all((args.root, args.test_root, args.runtime, args.marker))
                or not _validate_child_paths(args.root, args.test_root, args.runtime, args.marker)):
            return _fail("NATIVE_CUSTODY_INVALID_PRIVATE_CONTEXT")
        try:
            from native_keyring_filesystem_fixture import run_stage
            commands = _test_commands(args.offline, args.prebuilt_test_dir,
                                      args.repository_sha256, args.endpoint_sha256)
            daemon, gdbus = _which("gnome-keyring-daemon"), _which("gdbus")
            if daemon is None or gdbus is None:
                return _fail("NATIVE_CUSTODY_REQUIRED_TOOL_MISSING")
            return run_stage(args.root, args.test_root, args.runtime, commands[1],
                             _read_restart_request, references, daemon, gdbus)
        except (OSError, ValueError, ImportError, subprocess.TimeoutExpired):
            return _fail("NATIVE_CUSTODY_KEYRING_FAILED")
    if args.internal_filesystem:
        if (not all((args.root, args.test_root, args.runtime, args.marker))
                or not _validate_child_paths(args.root, args.test_root, args.runtime, args.marker)):
            return _fail("NATIVE_CUSTODY_INVALID_PRIVATE_CONTEXT")
        try:
            from native_filesystem_fixture import run_stage
            commands = _test_commands(args.offline, args.prebuilt_test_dir,
                                      args.repository_sha256, args.endpoint_sha256)
            return run_stage(args.root, args.test_root, commands[1], _read_restart_request, references,
                             repository_command=commands[0])
        except (OSError, ValueError, ImportError, subprocess.TimeoutExpired):
            return _fail("NATIVE_CUSTODY_FILESYSTEM_FAILED")
    if args.internal_child:
        if not all((args.root, args.test_root, args.runtime, args.marker)):
            return _fail("NATIVE_CUSTODY_INVALID_PRIVATE_CONTEXT")
        return _child(args.root, args.test_root, args.runtime, args.marker, args.offline, args.fixture,
                      args.prebuilt_test_dir, args.repository_sha256, args.endpoint_sha256,
                      args.service_replacement, args.filesystem_exhaustion,
                      args.endpoint_crashes, args.endpoint_phase_sha256, args.service_crashes,
                      **({"endpoint_recovery": True, "endpoint_recovery_digest": args.endpoint_recovery_sha256}
                         if args.endpoint_recovery else {}),
                      **({"recovery_case": args.recovery_case} if args.recovery_case is not None else {}),
                      **({"keyring_exhaustion": True} if args.keyring_exhaustion else {}))
    try:
        _test_commands(args.offline, args.prebuilt_test_dir, args.repository_sha256, args.endpoint_sha256,
                       args.endpoint_crashes, args.endpoint_phase_sha256,
                       **({"endpoint_recovery": True,
                           "endpoint_recovery_digest": args.endpoint_recovery_sha256}
                          if args.endpoint_recovery else {}),
                       **({"recovery_case": args.recovery_case} if args.recovery_case is not None else {}))
    except ValueError:
        return _fail("NATIVE_CUSTODY_PREBUILT_INPUTS_INVALID")
    dbus = _which("dbus-run-session")
    daemon = _which("gnome-keyring-daemon")
    if (args.filesystem_exhaustion or args.keyring_exhaustion) and any(_which(name) is None for name in ("unshare", "mount", "umount")):
        return _fail("NATIVE_CUSTODY_REQUIRED_TOOL_MISSING")
    if dbus is None or _which("gdbus") is None or (args.prebuilt_test_dir is None and _which("cargo") is None) or (daemon is None and not args.fixture):
        return _fail("NATIVE_CUSTODY_REQUIRED_TOOL_MISSING")
    if args.fixture:
        fixture_script = Path(__file__).resolve().with_name("native_secret_service_fixture.py")
        if not fixture_script.is_file() or fixture_script.is_symlink():
            return _fail("NATIVE_CUSTODY_FIXTURE_UNAVAILABLE")
        try:
            for module in ("dbus", "gi", "cryptography"):
                importlib.import_module(module)
        except ImportError:
            return _fail("NATIVE_CUSTODY_FIXTURE_DEPENDENCY_MISSING")
    with tempfile.TemporaryDirectory(prefix="wobbegong-native-custody-") as temporary:
        root = Path(temporary)
        paths = [root / name for name in ("data", "config", "cache", "state", "runtime", "tests")]
        for path in paths:
            path.mkdir(mode=0o700)
        marker = root / "private-marker"
        marker.write_text(MARKER_TEXT, encoding="ascii")
        marker.chmod(0o600)
        bus_config = _write_bus_config(root)
        env = _private_env(root, root / "tests", args.fixture)
        command = [
            dbus,
            f"--config-file={bus_config}",
            "--",
            sys.executable,
            str(Path(__file__).resolve()),
            "--internal-child",
            "--root",
            str(root),
            "--test-root",
            str(root / "tests"),
            "--runtime",
            str(root / "runtime"),
            "--marker",
            str(marker),
        ]
        if args.offline:
            command.append("--offline")
        if args.fixture:
            command.append("--fixture")
        if args.service_replacement:
            command.append("--service-replacement")
        if args.filesystem_exhaustion:
            command.append("--filesystem-exhaustion")
        if args.keyring_exhaustion:
            command.append("--keyring-exhaustion")
        if args.endpoint_crashes:
            command.append("--endpoint-crashes")
        if args.endpoint_recovery:
            command.append("--endpoint-recovery")
        if args.recovery_case is not None:
            command.extend(["--recovery-case", args.recovery_case])
        if args.service_crashes:
            command.append("--service-crashes")
        if args.prebuilt_test_dir is not None:
            command.extend([
                "--prebuilt-test-dir", str(args.prebuilt_test_dir),
                "--repository-sha256", args.repository_sha256,
                "--endpoint-sha256", args.endpoint_sha256,
            ])
            if args.endpoint_crashes:
                command.extend(["--endpoint-phase-sha256", args.endpoint_phase_sha256])
            if args.endpoint_recovery:
                command.extend(["--endpoint-recovery-sha256", args.endpoint_recovery_sha256])
        result_code = _run_private_group(command, env)
        if result_code == 0:
            print("FIXTURE_CUSTODY_RUN_OK" if args.fixture else "NATIVE_CUSTODY_RUN_OK")
        else:
            print("FIXTURE_CUSTODY_RUN_FAILED" if args.fixture else "NATIVE_CUSTODY_RUN_FAILED")
        return result_code


if __name__ == "__main__":
    raise SystemExit(main())
