#!/usr/bin/env python3
"""Ten fixed independent native endpoint stages, using disposable private state.

The same-host courier carries public fixture bootstrap and sealed DM/ACK bytes
only. No network, public bootstrap API, hostile-peer isolation, production
permit, or physical key/data separation is claimed. Own-build digest checks
establish integrity, not release authorization. All child output is discarded.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

try:
    from scripts import run_native_namespace_loss_tests as namespaces
except ModuleNotFoundError:
    import run_native_namespace_loss_tests as namespaces

managed = namespaces.managed
custody = managed.custody
ARTIFACT = "endpoint-peer-tests"
DIGEST_KEY = "WOBBEGONG_PEER_ENDPOINT_SHA256"
MAX_PUBLIC = 144 * 1024 + 1104
MAX_SEALED = 64 * 1024 + 44
CHILD_BOUND = 90
STAGE_BOUND = 120
TEST_PREFIX = (custody.ENDPOINT_RECOVERY_TEST
               + "::owned_receive_tests::ack_queue_tests::received_ack_tests::peer_process_tests::")
TESTS = (
    "native_peer_initialize_sender", "native_peer_initialize_receiver",
    "native_peer_pin_sender", "native_peer_pin_receiver", "native_peer_send",
    "native_peer_receive", "native_peer_apply_ack", "native_peer_retry_send",
    "native_peer_retry_receive", "native_peer_retry_ack",
)
ROLES = (0, 1, 0, 1, 0, 1, 0, 0, 1, 0)
OUTPUTS = (
    ("peer-public.v1.bin",), ("peer-public.v1.bin",), (), (),
    ("peer-send-proof.v1.bin", "peer-send.v1.bin"),
    ("peer-receive-proof.v1.bin", "peer-ack.v1.bin"),
    ("peer-ack-proof.v1.bin",), ("peer-send-retry.v1.bin",),
    ("peer-ack-retry.v1.bin",), (),
)
COURIERS = {
    4: (0, "peer-send.v1.bin", 1, "peer-incoming.v1.bin"),
    5: (1, "peer-ack.v1.bin", 0, "peer-ack-incoming.v1.bin"),
    7: (0, "peer-send-retry.v1.bin", 1, "peer-incoming-retry.v1.bin"),
    8: (1, "peer-ack-retry.v1.bin", 0, "peer-ack-retry-incoming.v1.bin"),
}


def fixed_selector(stage: int) -> str:
    if type(stage) is not int or not 0 <= stage < len(TESTS):
        raise ValueError("fixed stage refused")
    return TEST_PREFIX + TESTS[stage]


def marker(stage: int) -> tuple[str, bytes]:
    fixed_selector(stage)
    return f"peer-stage-{stage:02}.ready", f"native-peer-stage-{stage:02}-v1\n".encode("ascii")


def validate_inputs(directory: Path, digest: str) -> Path:
    if (not directory.is_absolute() or not custody._private_directory(directory, directory.parent)
            or stat.S_IMODE(directory.stat().st_mode) != 0o700
            or {path.name for path in directory.iterdir()} != {ARTIFACT}):
        raise ValueError("private inputs refused")
    return managed.validate_artifact(directory / ARTIFACT, digest)


def record_path(root: Path, name: str) -> Path:
    if type(name) is not str or not name or Path(name).name != name or name in (".", ".."):
        raise ValueError("private record refused")
    if (not custody._private_directory(root, root.parent)
            or stat.S_IMODE(root.stat().st_mode) != 0o700
            or not custody._private_directory(root / "tests", root)
            or stat.S_IMODE((root / "tests").stat().st_mode) != 0o700):
        raise ValueError("private context refused")
    return root / "tests" / name


def read_record(root: Path, name: str, maximum: int) -> bytes:
    if type(maximum) is not int or not 0 < maximum <= MAX_PUBLIC:
        raise ValueError("private record refused")
    descriptor = os.open(record_path(root, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1
                or not 0 < metadata.st_size <= maximum):
            raise ValueError("private record refused")
        data = stream.read(maximum + 1)
        if len(data) != metadata.st_size or len(data) > maximum:
            raise ValueError("private record refused")
        return data


def write_record(root: Path, name: str, data: bytes, maximum: int) -> None:
    if (type(data) is not bytes or type(maximum) is not int
            or not 0 < len(data) <= maximum <= MAX_PUBLIC):
        raise ValueError("private record refused")
    descriptor = os.open(record_path(root, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if read_record(root, name, maximum) != data:
        raise ValueError("private record refused")


def public_record(data: bytes) -> bytes:
    # Structural courier bound only; the endpoint verifies the actual signatures,
    # identity history, root pin and prekey authorization before accepting it.
    if not 80 < len(data) <= MAX_PUBLIC or data[:8] != b"WBGPUB02":
        raise ValueError("private record refused")
    history = int.from_bytes(data[72:76], "big")
    if not 0 < history <= 144 * 1024:
        raise ValueError("private record refused")
    offset = 76 + history
    for _ in range(2):
        if offset + 2 > len(data):
            raise ValueError("private record refused")
        length = int.from_bytes(data[offset:offset + 2], "big")
        if not 0 < length <= 512 or offset + 2 + length > len(data):
            raise ValueError("private record refused")
        offset += 2 + length
    if offset != len(data):
        raise ValueError("private record refused")
    return data[8:40]


def sealed_record(data: bytes) -> None:
    if (not 44 < len(data) <= MAX_SEALED or data[:8] != b"WBGSEA01"
            or data[8:40] == bytes(32)
            or int.from_bytes(data[40:44], "big") != len(data) - 44):
        raise ValueError("private record refused")


def completed(root: Path, stage: int) -> bool:
    name, payload = marker(stage)
    return custody._read_restart_request(record_path(root, name), payload)


def courier(roots: tuple[Path, Path], stage: int) -> None:
    fixed_selector(stage)
    if len(roots) != 2 or roots[0] == roots[1]:
        raise ValueError("private context refused")
    if stage == 1:
        if not completed(roots[0], 0) or not completed(roots[1], 1):
            raise ValueError("native campaign refused")
        records = tuple(read_record(root, "peer-public.v1.bin", MAX_PUBLIC) for root in roots)
        pins = tuple(public_record(data) for data in records)
        if pins[0] == pins[1] or records[0][40:72] == records[1][40:72]:
            raise ValueError("private record refused")
        for index in range(2):
            write_record(roots[index], "peer-import.v1.bin", records[1 - index], MAX_PUBLIC)
            write_record(roots[index], "peer-root.v1.bin", pins[1 - index], 32)
    elif stage in COURIERS:
        source, name, target, destination = COURIERS[stage]
        if not completed(roots[source], stage):
            raise ValueError("native campaign refused")
        data = read_record(roots[source], name, MAX_SEALED)
        sealed_record(data)
        write_record(roots[target], destination, data, MAX_SEALED)
    else:
        raise ValueError("fixed courier refused")


def stage_context(root: Path, endpoint: Path, stage: int, *, before_bus: bool) -> None:
    fixed_selector(stage)
    context = (managed.pre_bus_context(root) if before_bus else custody._validate_child_paths(
        root, root / "tests", root / "runtime", root / "private-marker"))
    if not context or validate_inputs(endpoint.parent, os.environ.get(DIGEST_KEY)) != endpoint:
        raise ValueError("private context refused")
    for prior in range(len(TESTS)):
        if prior < stage and ROLES[prior] == ROLES[stage]:
            if not completed(root, prior):
                raise ValueError("native campaign refused")
        elif os.path.lexists(record_path(root, marker(prior)[0])):
            raise ValueError("preexisting evidence refused")
    if any(os.path.lexists(record_path(root, name)) for name in OUTPUTS[stage]):
        raise ValueError("preexisting evidence refused")
    if stage > 1:
        pin = read_record(root, "peer-root.v1.bin", 32)
        if len(pin) != 32 or pin != public_record(read_record(root, "peer-import.v1.bin", MAX_PUBLIC)):
            raise ValueError("private record refused")


def init_command(root: Path, endpoint: Path, stage: int) -> list[str]:
    fixed_selector(stage)
    return [sys.executable, str(Path(__file__).resolve()), "--namespace-child", str(root), str(endpoint), str(stage)]


def namespace_command(root: Path, endpoint: Path, stage: int) -> list[str]:
    return ["/usr/bin/unshare", "--user", "--map-current-user", "--mount", "--propagation", "private",
            "--pid", "--fork", "--kill-child", "--mount-proc", "--", *init_command(root, endpoint, stage)]


class PeerNamespace(namespaces.OwnedNamespace):
    """Reuse reserved-child cleanup and read-only pidfd observation unchanged."""

    def __init__(self, root: Path, endpoint: Path, stage: int, environment: dict[str, str]):
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise ValueError("private child policy refused")
        self.expected_init = init_command(root, endpoint, stage)
        self.init = None
        self.reaped = False
        self.reserved = True
        self.status = None
        self.child = subprocess.Popen(namespace_command(root, endpoint, stage), env=environment,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def run_stage(root: Path, endpoint: Path, stage: int, environment: dict[str, str], owned: list) -> None:
    fixed_selector(stage)
    if os.path.lexists(record_path(root, marker(stage)[0])):
        raise ValueError("preexisting evidence refused")
    child = PeerNamespace(root, endpoint, stage, environment)
    owned.append(child)
    try:
        child.observe_init()
        custody._wait_unreaped(child.child.pid, STAGE_BOUND)
    finally:
        child.stop_and_reap()
    if child.status != 0 or not child.proven_dead() or not completed(root, stage):
        raise ValueError("native campaign refused")
    if os.path.lexists(root / "bus"):
        namespaces.remove_dead_bus(root)


def namespace_child(root: Path, endpoint: Path, stage: int) -> int:
    if os.getpid() != 1:
        raise ValueError("private PID namespace required")
    stage_context(root, endpoint, stage, before_bus=True)
    command = ["/usr/bin/dbus-run-session", f"--config-file={root / 'dbus.conf'}", "--",
               sys.executable, str(Path(__file__).resolve()), "--bus-child", str(root), str(endpoint), str(stage)]
    return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=STAGE_BOUND - 5).returncode


def bus_child(root: Path, endpoint: Path, stage: int) -> int:
    stage_context(root, endpoint, stage, before_bus=False)
    expected = b"\0".join(os.fsencode(arg) for arg in init_command(root, endpoint, stage)) + b"\0"
    if namespaces.bounded_proc(Path("/proc/1/cmdline"), 4096) != expected:
        raise ValueError("namespace identity refused")
    daemon, gdbus = shutil.which("gnome-keyring-daemon"), shutil.which("gdbus")
    if daemon is None or gdbus is None:
        raise ValueError("prepared tools required")
    control = root / "runtime" / f"k-{stage:02}"
    if not custody._control_socket_path_fits(control):
        raise ValueError("private control refused")
    control.mkdir(mode=0o700)
    environment = managed.private_env(root)
    environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={root / 'bus'}"
    process = subprocess.Popen([daemon, "--foreground", "--unlock", "--components=secrets",
        f"--control-directory={control}"], env=environment, stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert process.stdin is not None
        process.stdin.write(b"wobbegong-disposable-custody-password\n")
        process.stdin.close()
        if not custody._wait_for_secret_service(gdbus):
            raise ValueError("private service unavailable")
        environment.update({"WOBBEGONG_RUN_NATIVE_RECOVERY_TEST": "1", "WOBBEGONG_RUN_NATIVE_PEER_PROCESS_TEST": "1"})
        return subprocess.run([str(endpoint), "--exact", fixed_selector(stage), "--test-threads=1"],
            env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=CHILD_BOUND).returncode
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=namespaces.EXIT_BOUND)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=namespaces.EXIT_BOUND)


def prepare_root() -> Path:
    root = Path(tempfile.mkdtemp(prefix="wbg-peer-")).resolve()
    for name in ("data", "config", "cache", "state", "runtime", "tests"):
        (root / name).mkdir(mode=0o700)
    custody._write_restart_ack(root / "private-marker", custody.MARKER_TEXT.encode("ascii"))
    custody._write_bus_config(root)
    return root


def campaign(endpoint: Path, digest: str) -> None:
    # Only roots returned by our allocation are eligible for cleanup. No old
    # failed state, discovered PID, personal keyring or caller path is deleted.
    roots = []
    owned = []
    success = False
    try:
        roots.append(prepare_root())
        roots.append(prepare_root())
        for stage in range(len(TESTS)):
            print(f"NATIVE_PEER_STAGE_{stage:02}_START", flush=True)
            environment = managed.private_env(roots[ROLES[stage]])
            environment[DIGEST_KEY] = digest
            run_stage(roots[ROLES[stage]], endpoint, stage, environment, owned)
            validate_inputs(endpoint.parent, digest)
            if stage == 1 or stage in COURIERS:
                courier(tuple(roots), stage)
            print(f"NATIVE_PEER_STAGE_{stage:02}_OK", flush=True)
        success = True
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("NATIVE_PEER_CASE_DETAIL_" + namespaces.failure_detail(error), flush=True)
        raise
    finally:
        try:
            try:
                safe = all(child.proven_dead() for child in owned)
            except (OSError, ValueError):
                safe = False
            if safe and success:
                for root in roots:
                    shutil.rmtree(root)
            else:
                print("NATIVE_PEER_STATE_RETAINED", flush=True)
            if not safe:
                raise ValueError("private cleanup unverified")
        finally:
            for child in owned:
                child.close_observation()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path)
    parser.add_argument("--endpoint-sha256")
    parser.add_argument("--namespace-child", nargs=3, help=argparse.SUPPRESS)
    parser.add_argument("--bus-child", nargs=3, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.namespace_child is not None or args.bus_child is not None:
            if (args.namespace_child is not None and args.bus_child is not None
                    or args.artifact_dir is not None or args.endpoint_sha256 is not None):
                raise ValueError("conflicting stages")
            handler, values = ((namespace_child, args.namespace_child) if args.namespace_child
                               else (bus_child, args.bus_child))
            if values[2] not in tuple(str(index) for index in range(len(TESTS))):
                raise ValueError("fixed stage refused")
            return handler(Path(values[0]), Path(values[1]), int(values[2]))
        if args.artifact_dir is None:
            raise ValueError("explicit own-build inputs required")
        endpoint = validate_inputs(args.artifact_dir, args.endpoint_sha256)
        if (signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
                or not managed.fixed_tool(Path("/usr/bin/unshare"), managed.UNSHARE_SHA256)
                or any(shutil.which(name) is None for name in ("dbus-run-session", "gdbus", "gnome-keyring-daemon"))):
            raise ValueError("prepared tools required")
        campaign(endpoint, args.endpoint_sha256)
        print("NATIVE_PEER_PROCESS_RUN_OK", flush=True)
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("NATIVE_PEER_DETAIL_" + namespaces.failure_detail(error), flush=True)
        print("NATIVE_PEER_PROCESS_FAILED", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
