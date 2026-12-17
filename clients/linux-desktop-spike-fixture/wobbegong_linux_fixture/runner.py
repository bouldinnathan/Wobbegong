"""Fail-closed anonymous-pipe runner and monotonic observation report."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import selectors
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO, Callable, Final

from .protocol import (
    FIXTURE_ID,
    FIXTURE_VERSION,
    MAX_FRAME_BYTES,
    REPORT_ID,
    FixtureError,
    canonical_json_line,
    canonical_json_payload,
    frame_payload,
    load_committed_fixture,
    request_for_step,
    strict_json_loads,
    validate_response,
)


CALL_TIMEOUT_SECONDS: Final = 3.0
SHUTDOWN_TIMEOUT_SECONDS: Final = 1.0
MAX_HOST_PATH_BYTES: Final = 4_096
MAX_HOST_BYTES: Final = 128 * 1024 * 1024
_MFD_EXEC: Final = 0x0010


def _validate_host_path(value: str) -> Path:
    if (
        not isinstance(value, str)
        or "\x00" in value
        or not os.path.isabs(value)
        or len(os.fsencode(value)) > MAX_HOST_PATH_BYTES
    ):
        raise FixtureError("InvalidHostPath")
    supplied = Path(value)
    try:
        supplied.lstat()
        path = supplied.resolve(strict=True)
    except OSError:
        raise FixtureError("HostUnavailable") from None
    if supplied.is_symlink() or supplied != path:
        raise FixtureError("InvalidHostPath")
    if not path.is_file() or not os.access(path, os.X_OK):
        raise FixtureError("HostUnavailable")
    return path


def _create_executable_memfd() -> int:
    """Create one private, sealable Linux memory file for the host snapshot."""

    create = getattr(os, "memfd_create", None)
    if create is None:
        raise FixtureError("HostUnavailable")
    flags = getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 0)
    if not flags & getattr(os, "MFD_ALLOW_SEALING", 0):
        raise FixtureError("HostUnavailable")
    try:
        # Linux 6.3 added MFD_EXEC. Try it explicitly so systems configured to
        # require an execution decision accept the snapshot, then retain a
        # compatibility path for older kernels that reject the unknown flag.
        return create("wobbegong-core-host", flags | _MFD_EXEC)
    except OSError as error:
        if error.errno != errno.EINVAL:
            raise FixtureError("HostUnavailable") from None
    try:
        return create("wobbegong-core-host", flags)
    except OSError:
        raise FixtureError("HostUnavailable") from None


def _write_snapshot(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise FixtureError("HostUnavailable")
        view = view[written:]


def _open_host(value: str) -> tuple[int, str]:
    """Copy the selected executable into the sealed object the child executes."""

    path = _validate_host_path(value)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise FixtureError("HostUnavailable") from None
    snapshot: int | None = None
    try:
        before = os.fstat(descriptor)
        path_metadata = os.lstat(path)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size < 1
            or before.st_size > MAX_HOST_BYTES
            or not before.st_mode & 0o111
            or (before.st_dev, before.st_ino)
            != (path_metadata.st_dev, path_metadata.st_ino)
        ):
            raise FixtureError("HostUnavailable")
        snapshot = _create_executable_memfd()
        copied_digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, 128 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_HOST_BYTES:
                raise FixtureError("HostUnavailable")
            copied_digest.update(chunk)
            _write_snapshot(snapshot, chunk)
        after = os.fstat(descriptor)
        if (
            total != before.st_size
            or (
                before.st_dev,
                before.st_ino,
                before.st_mode,
                before.st_nlink,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            )
            != (
                after.st_dev,
                after.st_ino,
                after.st_mode,
                after.st_nlink,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            )
        ):
            raise FixtureError("HostUnavailable")

        os.fchmod(snapshot, 0o500)
        required_seals = (
            fcntl.F_SEAL_WRITE
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_SEAL
        )
        fcntl.fcntl(snapshot, fcntl.F_ADD_SEALS, required_seals)
        applied_seals = fcntl.fcntl(snapshot, fcntl.F_GET_SEALS)
        if applied_seals & required_seals != required_seals:
            raise FixtureError("HostUnavailable")

        sealed = os.fstat(snapshot)
        if not stat.S_ISREG(sealed.st_mode) or sealed.st_size != total:
            raise FixtureError("HostUnavailable")
        os.lseek(snapshot, 0, os.SEEK_SET)
        sealed_digest = hashlib.sha256()
        sealed_total = 0
        while True:
            chunk = os.read(snapshot, 128 * 1024)
            if not chunk:
                break
            sealed_total += len(chunk)
            if sealed_total > MAX_HOST_BYTES:
                raise FixtureError("HostUnavailable")
            sealed_digest.update(chunk)
        if sealed_total != total or sealed_digest.digest() != copied_digest.digest():
            raise FixtureError("HostUnavailable")
        os.lseek(snapshot, 0, os.SEEK_SET)
    except (AttributeError, OSError, ValueError, FixtureError):
        if snapshot is not None:
            try:
                os.close(snapshot)
            except OSError:
                pass
        raise FixtureError("HostUnavailable") from None
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    return snapshot, sealed_digest.hexdigest()


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FixtureError("HostTimeout")
    return remaining


def _wait_fd(fd: int, event: int, deadline: float) -> None:
    selector = selectors.DefaultSelector()
    try:
        try:
            selector.register(fd, event)
            if not selector.select(_remaining(deadline)):
                raise FixtureError("HostTimeout")
        except FixtureError:
            raise
        except (KeyError, OSError, ValueError):
            raise FixtureError("HostIoFailure") from None
    finally:
        selector.close()


def _write_all(fd: int, data: bytes, deadline: float) -> None:
    view = memoryview(data)
    while view:
        _wait_fd(fd, selectors.EVENT_WRITE, deadline)
        try:
            count = os.write(fd, view)
        except BlockingIOError:
            continue
        except OSError:
            raise FixtureError("HostIoFailure") from None
        if count <= 0:
            raise FixtureError("HostIoFailure")
        view = view[count:]


def _read_exact(fd: int, size: int, deadline: float) -> bytes:
    result = bytearray()
    while len(result) < size:
        _wait_fd(fd, selectors.EVENT_READ, deadline)
        try:
            chunk = os.read(fd, size - len(result))
        except BlockingIOError:
            continue
        except OSError:
            raise FixtureError("HostIoFailure") from None
        if not chunk:
            raise FixtureError("HostIoFailure")
        result.extend(chunk)
    return bytes(result)


def _read_response(fd: int, deadline: float) -> dict[str, Any]:
    header = _read_exact(fd, 4, deadline)
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise FixtureError("FrameBound")
    return strict_json_loads(_read_exact(fd, length, deadline))


def _close_stream(stream: BinaryIO | None) -> None:
    if stream is not None:
        try:
            stream.close()
        except OSError:
            pass


def _signal_process_group(
    process: subprocess.Popen[bytes],
    process_group_id: int,
    signal_number: int,
) -> None:
    try:
        os.killpg(process_group_id, signal_number)
    except OSError:
        try:
            os.kill(process.pid, signal_number)
        except OSError:
            pass


def _stop_process(
    process: subprocess.Popen[bytes],
    process_group_id: int,
    pid_descriptor: int | None,
) -> None:
    _close_stream(process.stdin)
    _signal_process_group(process, process_group_id, signal.SIGTERM)
    if pid_descriptor is not None:
        try:
            _wait_fd(
                pid_descriptor,
                selectors.EVENT_READ,
                time.monotonic() + 0.25,
            )
        except FixtureError:
            pass

    # The leader has not been reaped here. Its process-group identity therefore
    # remains reserved while SIGKILL reaches descendants that stayed in the
    # original process group and ignored termination or inherited a pipe.
    _signal_process_group(process, process_group_id, signal.SIGKILL)
    try:
        process.wait(timeout=0.25)
    except (OSError, subprocess.TimeoutExpired):
        threading.Thread(
            target=_reap_process,
            args=(process,),
            name="wobbegong-fixture-host-reaper",
            daemon=True,
        ).start()
    _close_stream(process.stdout)


def _reap_process(process: subprocess.Popen[bytes]) -> None:
    try:
        process.wait()
    except OSError:
        pass


def _success_report(
    fixture: Mapping[str, Any],
    fixture_sha256: str,
    *,
    host_sha256: str,
    spawn_ns: int,
    startup_ns: int,
    step_observations: list[dict[str, Any]],
    total_ns: int,
) -> dict[str, Any]:
    return {
        "fixture": {
            "id": FIXTURE_ID,
            "sha256": fixture_sha256,
            "version": dict(FIXTURE_VERSION),
        },
        "host_artifact": {
            "path_included": False,
            "sha256": host_sha256,
        },
        "host_path_included": False,
        "moratoria": fixture["moratoria"],
        "nonclaims": fixture["nonclaims"],
        "observations": {
            "clock": "python_perf_counter_ns_monotonic",
            "spawn_ns": spawn_ns,
            "startup_to_first_response_ns": startup_ns,
            "steps": step_observations,
            "timings_are_observations_not_thresholds": True,
            "total_ns": total_ns,
        },
        "passed": True,
        "report_id": REPORT_ID,
    }


def _run_loaded_fixture(
    core_host: str,
    fixture: Mapping[str, Any],
    fixture_sha256: str,
    *,
    host_argument: str = "--stdio-protocol-v1",
    request_builder: Callable[[Mapping[str, Any]], Mapping[str, Any]] = request_for_step,
    response_validator: Callable[
        [Mapping[str, Any], Mapping[str, Any]], None
    ] = validate_response,
    report_builder: Callable[..., dict[str, Any]] = _success_report,
) -> dict[str, Any]:
    """Execute an already validated repository-owned transcript."""

    host_descriptor, host_sha256 = _open_host(core_host)
    descriptor_path = f"/proc/self/fd/{host_descriptor}"
    if not os.path.exists(descriptor_path):
        os.close(host_descriptor)
        raise FixtureError("HostUnavailable")
    run_started = time.perf_counter_ns()
    spawn_started = time.perf_counter_ns()
    try:
        try:
            process = subprocess.Popen(
                [descriptor_path, host_argument],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                close_fds=True,
                cwd="/",
                env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
                pass_fds=(host_descriptor,),
                shell=False,
                start_new_session=True,
            )
        except (OSError, ValueError):
            raise FixtureError("HostUnavailable") from None
    finally:
        os.close(host_descriptor)
    spawn_ns = time.perf_counter_ns() - spawn_started
    process_group_id = process.pid
    pid_descriptor: int | None = None
    try:
        if os.getpgid(process.pid) != process_group_id:
            raise FixtureError("HostUnavailable")
        pid_descriptor = os.pidfd_open(process.pid, 0)
    except (AttributeError, OSError, FixtureError):
        _stop_process(process, process_group_id, pid_descriptor)
        raise FixtureError("HostUnavailable") from None
    stdin = process.stdin
    stdout = process.stdout
    if stdin is None or stdout is None:
        _stop_process(process, process_group_id, pid_descriptor)
        os.close(pid_descriptor)
        raise FixtureError("HostIoFailure")

    completed = False
    leader_reaped = False
    try:
        try:
            input_fd = stdin.fileno()
            output_fd = stdout.fileno()
            os.set_blocking(input_fd, False)
            os.set_blocking(output_fd, False)
        except (OSError, ValueError):
            raise FixtureError("HostIoFailure") from None

        startup_ns = 0
        step_observations: list[dict[str, Any]] = []
        for step in fixture["steps"]:
            step_started = time.perf_counter_ns()
            deadline = time.monotonic() + CALL_TIMEOUT_SECONDS
            request = request_builder(step)
            encoded_request = frame_payload(canonical_json_payload(request))
            _write_all(input_fd, encoded_request, deadline)
            response = _read_response(output_fd, deadline)
            response_validator(step, response)
            elapsed_ns = time.perf_counter_ns() - step_started
            step_observations.append(
                {
                    "elapsed_ns": elapsed_ns,
                    "operation": step["operation"],
                    "sequence": step["sequence"],
                }
            )
            if step["sequence"] == 1:
                startup_ns = time.perf_counter_ns() - run_started

        _close_stream(stdin)
        try:
            _wait_fd(
                pid_descriptor,
                selectors.EVENT_READ,
                time.monotonic() + SHUTDOWN_TIMEOUT_SECONDS,
            )
        except FixtureError:
            raise FixtureError("HostShutdownFailure") from None
        try:
            trailing = os.read(output_fd, 1)
        except BlockingIOError:
            # A writer survived the host leader. Keep the unreaped leader's
            # process-group identity reserved so cleanup can safely signal the
            # original group rather than a reused numeric group ID.
            raise FixtureError("HostShutdownFailure") from None
        except OSError:
            raise FixtureError("HostIoFailure") from None
        if trailing:
            raise FixtureError("UnexpectedTrailingOutput")
        # The leader is exited but intentionally unreaped, so its process-group
        # number cannot be reused while original-group descendants are killed.
        _signal_process_group(process, process_group_id, signal.SIGKILL)
        try:
            return_code = process.wait(timeout=0.25)
            leader_reaped = True
        except (OSError, subprocess.TimeoutExpired):
            raise FixtureError("HostShutdownFailure") from None
        if return_code != 0:
            raise FixtureError("HostNonzeroExit")

        total_ns = time.perf_counter_ns() - run_started
        completed = True
        return report_builder(
            fixture,
            fixture_sha256,
            host_sha256=host_sha256,
            spawn_ns=spawn_ns,
            startup_ns=startup_ns,
            step_observations=step_observations,
            total_ns=total_ns,
        )
    finally:
        if completed or leader_reaped:
            _close_stream(stdin)
            _close_stream(stdout)
        else:
            _stop_process(process, process_group_id, pid_descriptor)
        os.close(pid_descriptor)


def run_fixture(core_host: str) -> dict[str, Any]:
    """Load and execute only the exact committed fixture transcript."""

    fixture, fixture_sha256 = load_committed_fixture()
    return _run_loaded_fixture(core_host, fixture, fixture_sha256)


def _failure_report(code: str) -> dict[str, Any]:
    return {
        "error": {"code": code},
        "passed": False,
        "report_id": REPORT_ID,
    }


def _emit(report: Mapping[str, Any]) -> bool:
    try:
        sys.stdout.write(canonical_json_line(report).decode("ascii"))
        sys.stdout.flush()
    except (OSError, UnicodeError):
        return False
    return True


def main(arguments: Sequence[str] | None = None) -> int:
    """Run the exact CLI without argparse's noncanonical stderr output."""

    argv = list(sys.argv[1:] if arguments is None else arguments)
    try:
        if len(argv) != 2 or argv[0] != "--core-host":
            raise FixtureError("InvalidArguments")
        report = run_fixture(argv[1])
    except FixtureError as error:
        _emit(_failure_report(error.code))
        return 1
    except KeyboardInterrupt:
        _emit(_failure_report("Interrupted"))
        return 1
    except Exception:
        _emit(_failure_report("InternalFailure"))
        return 1
    return 0 if _emit(report) else 1
