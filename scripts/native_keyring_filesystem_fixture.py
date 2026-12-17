"""Fixed GNOME keyring-volume fault campaign; never fill an ambient volume."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess

try:
    from . import native_filesystem_fixture as volume_fixture
    from . import run_native_custody_tests as harness
except ImportError:
    import native_filesystem_fixture as volume_fixture
    import run_native_custody_tests as harness

MARKER = b"native-keyring-exhaustion-v2:4\n"
TEST = "keyring_filesystem::native_keyring_enospc_refuses_and_recovers_after_restart"


class _KeyringReplacement(harness._ServiceReplacement):
    """Fixed byte/inode pairs only; ordinary replacement remains two cases."""

    REQUESTS = harness._ServiceReplacement.REQUESTS * 2
    ACKS = harness._ServiceReplacement.ACKS * 2


def run_stage(root: Path, test_root: Path, runtime: Path, command: list[str],
              read_marker, reference_fds: tuple[int, int], daemon: str, gdbus: str) -> int:
    """Only called after the fixed runner validates its private bus and inputs."""
    volume = root / "filesystem"
    record = None
    service = None
    replacement = None
    child = None
    success = False
    try:
        volume_fixture._validate_namespace(reference_fds)
        if (test_root != root / "tests" or runtime != root / "runtime"
                or not volume_fixture._private_directory(volume, root)
                or any(volume.iterdir()) or volume_fixture._volume_record(volume) is not None
                or os.path.lexists(test_root / "keyring-filesystem-complete.ready")
                or harness._service_identity(gdbus) is not None):
            raise ValueError("keyring campaign not fresh")
        for index in range(4):
            for suffix in ("request", "ready", "pending"):
                if os.path.lexists(test_root / f"service-restart-{index}.{suffix}"):
                    raise ValueError("keyring restart evidence not fresh")
        control = runtime / "keyring-control"
        if not harness._control_socket_path_fits(control):
            raise ValueError("private control path too long")
        mounted = subprocess.run(
            ["mount", "--no-mtab", "--no-canonicalize", "-t", "tmpfs", "-o",
             f"size={volume_fixture.VOLUME_BYTES},nr_inodes={volume_fixture.VOLUME_INODES},mode=0700,nosuid,nodev,noexec",
             volume_fixture.SOURCE, str(volume)], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
        )
        if mounted.returncode:
            raise ValueError("private mount refused")
        record = volume_fixture._validate_volume(volume, root)
        control.mkdir(mode=0o700)
        if not harness._private_directory(control, root):
            raise ValueError("invalid private service control")
        daemon_env = os.environ.copy()
        # Only this owned service's storage moves. Private bus, control sockets,
        # test databases, markers and all other XDG directories stay outside.
        daemon_env["XDG_DATA_HOME"] = str(volume)
        service = subprocess.Popen(
            [daemon, "--foreground", "--unlock", "--components=secrets", f"--control-directory={control}"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=daemon_env,
        )
        replacement = _KeyringReplacement(service, daemon, gdbus, root, test_root,
                                          runtime, daemon_env=daemon_env)
        assert service.stdin is not None
        service.stdin.write(b"wobbegong-disposable-custody-password\n")
        service.stdin.close()
        if not harness._wait_for_secret_service(gdbus):
            raise ValueError("private service unavailable")
        replacement._owned_identity()
        test_env = os.environ.copy()
        test_env["WOBBEGONG_RUN_NATIVE_KEYRING_TEST"] = "1"
        test_env["WOBBEGONG_NATIVE_KEYRING_ROOT"] = str(volume)
        child = subprocess.Popen(command + ["--exact", TEST], env=test_env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL,
                                 cwd=Path(__file__).resolve().parent.parent)
        if replacement.wait(child, timeout_seconds=volume_fixture.STAGE_TIMEOUT) != 0:
            raise ValueError("private keyring test failed")
        if not read_marker(test_root / "keyring-filesystem-complete.ready", MARKER):
            raise ValueError("private keyring evidence missing")
        success = True
    except (OSError, ValueError, subprocess.TimeoutExpired):
        success = False
    finally:
        # Owned test first, then the latest owned daemon, then exact mount.
        # Descendants remain in the outer runner's reserved process group.
        try:
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            if replacement is not None:
                replacement.close()
            elif service is not None and service.poll() is None:
                service.kill()
                service.wait(timeout=5)
            if record is not None:
                if volume_fixture._validate_volume(volume, root) != record:
                    raise ValueError("private volume changed")
                result = subprocess.run(["umount", "--no-mtab", "--", str(volume)],
                                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, timeout=5)
                if result.returncode or volume_fixture._volume_record(volume) is not None:
                    success = False
        except (OSError, ValueError, subprocess.TimeoutExpired):
            # Never unmount before owned children are known gone. Outer group
            # cleanup/namespace exit is the final bound on an uncertain failure.
            success = False
    if not success:
        # Closed diagnostic vocabulary only; never echo an exception, test
        # stdout, path, root record, identifier or private key material.
        observation = "UNOBSERVED"
        try:
            path = test_root / "keyring-create-observation.ready"
            inode_path = test_root / "keyring-create-inode-observation.ready"
            if os.path.lexists(inode_path):
                path = inode_path
            if os.path.lexists(path):
                for label in ("ACKNOWLEDGED", "OTHER", *(f"WB-LNX-{i:03}" for i in range(1, 26))):
                    try:
                        if read_marker(path, (label + "\n").encode("ascii")):
                            observation = label
                            break
                    except ValueError:
                        continue
                else:
                    observation = "INVALID"
        except OSError:
            observation = "INVALID"
        print("NATIVE_CUSTODY_KEYRING_CREATE_" + observation, flush=True)
        progress = "UNOBSERVED"
        try:
            for index in range(12):
                if read_marker(test_root / f"keyring-progress-{index}.ready", b"keyring-progress\n"):
                    progress = str(index)
        except (OSError, ValueError):
            progress = "INVALID"
        print("NATIVE_CUSTODY_KEYRING_PROGRESS_" + progress, flush=True)
    print("NATIVE_CUSTODY_KEYRING_OK" if success else "NATIVE_CUSTODY_KEYRING_FAILED", flush=True)
    return 0 if success else 1
