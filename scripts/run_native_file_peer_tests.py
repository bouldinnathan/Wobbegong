#!/usr/bin/env python3
"""Ten fixed native file-peer stages over disposable private local state.

The same-host courier moves public fixture bootstrap and structurally canonical
encrypted file packages only. It provides no authentication, delivery, network,
SSH, production, or physical-separation claim. Own-build digests establish
integrity, not release authorization. All child output is discarded.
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
    from scripts import run_native_peer_process_tests as peer
    from scripts import validate_secure_file_wire as file_wire
except ModuleNotFoundError:
    import run_native_peer_process_tests as peer
    import validate_secure_file_wire as file_wire


namespaces = peer.namespaces
managed = peer.managed
custody = peer.custody
ARTIFACT_NAMES = ("endpoint-file-peer-tests", "carrier-worker")
DIGEST_KEYS = (
    "WOBBEGONG_FILE_PEER_ENDPOINT_SHA256",
    "WOBBEGONG_FILE_PEER_WORKER_SHA256",
)
MAX_PACKAGE = 66_560
CHILD_BOUND = 90
STAGE_BOUND = 120
TEST_PREFIX = peer.TEST_PREFIX + "file_tests::"
TESTS = (
    "native_file_peer_initialize_sender",
    "native_file_peer_initialize_receiver",
    "native_file_peer_pin_sender",
    "native_file_peer_pin_receiver",
    "native_file_peer_send",
    "native_file_peer_receive",
    "native_file_peer_apply_ack",
    "native_file_peer_retry_send",
    "native_file_peer_retry_receive",
    "native_file_peer_retry_ack",
)
ROLES = (0, 1, 0, 1, 0, 1, 0, 0, 1, 0)
OUTPUTS = (
    ("peer-public.v1.bin",),
    ("peer-public.v1.bin",),
    (),
    (),
    ("peer-send-proof.v1.bin", "peer-send.v1.bin", "file-peer-send.wbg"),
    ("peer-receive-proof.v1.bin", "peer-ack.v1.bin", "file-peer-ack.wbg"),
    ("peer-ack-proof.v1.bin",),
    ("file-peer-send-retry.wbg",),
    ("file-peer-ack-retry.wbg",),
    (),
)
COURIERS = {
    4: (0, "file-peer-send.wbg", 1, "file-peer-incoming.wbg"),
    5: (1, "file-peer-ack.wbg", 0, "file-peer-ack-incoming.wbg"),
    7: (0, "file-peer-send-retry.wbg", 1, "file-peer-incoming-retry.wbg"),
    8: (1, "file-peer-ack-retry.wbg", 0, "file-peer-ack-retry-incoming.wbg"),
}


def fixed_selector(stage: int) -> str:
    if type(stage) is not int or not 0 <= stage < len(TESTS):
        raise ValueError("fixed stage refused")
    return TEST_PREFIX + TESTS[stage]


def marker(stage: int) -> tuple[str, bytes]:
    fixed_selector(stage)
    return (f"file-peer-stage-{stage:02}.ready",
            f"native-file-peer-stage-{stage:02}-v1\n".encode("ascii"))


def validate_inputs(directory: Path, endpoint_digest: str, worker_digest: str) -> tuple[Path, Path]:
    if (not directory.is_absolute()
            or not custody._private_directory(directory, directory.parent)
            or stat.S_IMODE(directory.stat().st_mode) != 0o700
            or {path.name for path in directory.iterdir()} != set(ARTIFACT_NAMES)):
        raise ValueError("private inputs refused")
    return (
        managed.validate_artifact(directory / ARTIFACT_NAMES[0], endpoint_digest),
        managed.validate_artifact(directory / ARTIFACT_NAMES[1], worker_digest),
    )


def record_path(root: Path, name: str) -> Path:
    return peer.record_path(root, name)


def completed(root: Path, stage: int) -> bool:
    name, payload = marker(stage)
    return custody._read_restart_request(record_path(root, name), payload)


def encrypted_package(data: bytes) -> None:
    try:
        decoded = file_wire.decode(data, max_bytes=MAX_PACKAGE)
    except (TypeError, ValueError):
        raise ValueError("private record refused") from None
    if not isinstance(decoded, file_wire.EncryptedFilePackage):
        raise ValueError("private record refused")


def courier(roots: tuple[Path, Path], stage: int) -> None:
    fixed_selector(stage)
    if len(roots) != 2 or roots[0] == roots[1]:
        raise ValueError("private context refused")
    if stage == 1:
        if not completed(roots[0], 0) or not completed(roots[1], 1):
            raise ValueError("native campaign refused")
        records = tuple(peer.read_record(root, "peer-public.v1.bin", peer.MAX_PUBLIC)
                        for root in roots)
        pins = tuple(peer.public_record(data) for data in records)
        if pins[0] == pins[1] or records[0][40:72] == records[1][40:72]:
            raise ValueError("private record refused")
        for index in range(2):
            peer.write_record(roots[index], "peer-import.v1.bin", records[1 - index],
                              peer.MAX_PUBLIC)
            peer.write_record(roots[index], "peer-root.v1.bin", pins[1 - index], 32)
        return
    if stage not in COURIERS:
        raise ValueError("fixed courier refused")
    source, name, target, destination = COURIERS[stage]
    if not completed(roots[source], stage):
        raise ValueError("native campaign refused")
    data = peer.read_record(roots[source], name, MAX_PACKAGE)
    encrypted_package(data)
    peer.write_record(roots[target], destination, data, MAX_PACKAGE)


def stage_context(root: Path, endpoint: Path, worker: Path, stage: int,
                  *, before_bus: bool) -> None:
    fixed_selector(stage)
    context = (managed.pre_bus_context(root) if before_bus else custody._validate_child_paths(
        root, root / "tests", root / "runtime", root / "private-marker"))
    inputs = validate_inputs(endpoint.parent, *(os.environ.get(key) for key in DIGEST_KEYS))
    if not context or inputs != (endpoint, worker):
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
        pin = peer.read_record(root, "peer-root.v1.bin", 32)
        imported = peer.read_record(root, "peer-import.v1.bin", peer.MAX_PUBLIC)
        if len(pin) != 32 or pin != peer.public_record(imported):
            raise ValueError("private record refused")


def init_command(root: Path, endpoint: Path, worker: Path, stage: int) -> list[str]:
    fixed_selector(stage)
    return [sys.executable, str(Path(__file__).resolve()), "--namespace-child",
            str(root), str(endpoint), str(worker), str(stage)]


def namespace_command(root: Path, endpoint: Path, worker: Path, stage: int) -> list[str]:
    return ["/usr/bin/unshare", "--user", "--map-current-user", "--mount",
            "--propagation", "private", "--pid", "--fork", "--kill-child", "--mount-proc",
            "--", *init_command(root, endpoint, worker, stage)]


class FilePeerNamespace(namespaces.OwnedNamespace):
    """Use the existing reserved-child cleanup and pidfd observation contract."""

    def __init__(self, root: Path, endpoint: Path, worker: Path, stage: int,
                 environment: dict[str, str]):
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise ValueError("private child policy refused")
        self.expected_init = init_command(root, endpoint, worker, stage)
        self.init = None
        self.reaped = False
        self.reserved = True
        self.status = None
        self.child = subprocess.Popen(
            namespace_command(root, endpoint, worker, stage), env=environment,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )


def run_stage(root: Path, endpoint: Path, worker: Path, stage: int,
              environment: dict[str, str], owned: list[FilePeerNamespace]) -> None:
    fixed_selector(stage)
    if os.path.lexists(record_path(root, marker(stage)[0])):
        raise ValueError("preexisting evidence refused")
    child = FilePeerNamespace(root, endpoint, worker, stage, environment)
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


def namespace_child(root: Path, endpoint: Path, worker: Path, stage: int) -> int:
    if os.getpid() != 1:
        raise ValueError("private PID namespace required")
    stage_context(root, endpoint, worker, stage, before_bus=True)
    command = ["/usr/bin/dbus-run-session", f"--config-file={root / 'dbus.conf'}", "--",
               sys.executable, str(Path(__file__).resolve()), "--bus-child", str(root),
               str(endpoint), str(worker), str(stage)]
    return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=STAGE_BOUND - 5).returncode


def bus_child(root: Path, endpoint: Path, worker: Path, stage: int) -> int:
    stage_context(root, endpoint, worker, stage, before_bus=False)
    expected = b"\0".join(os.fsencode(arg) for arg in init_command(root, endpoint, worker, stage)) + b"\0"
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
    process = subprocess.Popen(
        [daemon, "--foreground", "--unlock", "--components=secrets",
         f"--control-directory={control}"], env=environment, stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        assert process.stdin is not None
        process.stdin.write(b"wobbegong-disposable-custody-password\n")
        process.stdin.close()
        if not custody._wait_for_secret_service(gdbus):
            raise ValueError("private service unavailable")
        environment.update({
            "WOBBEGONG_RUN_NATIVE_RECOVERY_TEST": "1",
            "WOBBEGONG_RUN_NATIVE_FILE_PEER_TEST": "1",
            "WOBBEGONG_PROXY_WORKER_ARTIFACT": str(worker),
        })
        return subprocess.run(
            [str(endpoint), "--exact", fixed_selector(stage), "--test-threads=1"],
            env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=CHILD_BOUND,
        ).returncode
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=namespaces.EXIT_BOUND)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=namespaces.EXIT_BOUND)


def prepare_root() -> Path:
    root = Path(tempfile.mkdtemp(prefix="wbg-file-peer-")).resolve()
    for name in ("data", "config", "cache", "state", "runtime", "tests"):
        (root / name).mkdir(mode=0o700)
    custody._write_restart_ack(root / "private-marker", custody.MARKER_TEXT.encode("ascii"))
    custody._write_bus_config(root)
    return root


def campaign(endpoint: Path, worker: Path, endpoint_digest: str, worker_digest: str) -> None:
    roots: list[Path] = []
    owned: list[FilePeerNamespace] = []
    success = False
    try:
        roots.append(prepare_root())
        roots.append(prepare_root())
        for stage in range(len(TESTS)):
            print(f"NATIVE_FILE_PEER_STAGE_{stage:02}_START", flush=True)
            environment = managed.private_env(roots[ROLES[stage]])
            environment.update(dict(zip(DIGEST_KEYS, (endpoint_digest, worker_digest), strict=True)))
            run_stage(roots[ROLES[stage]], endpoint, worker, stage, environment, owned)
            validate_inputs(endpoint.parent, endpoint_digest, worker_digest)
            if stage == 1 or stage in COURIERS:
                courier(tuple(roots), stage)
            print(f"NATIVE_FILE_PEER_STAGE_{stage:02}_OK", flush=True)
        if not all(completed(roots[ROLES[stage]], stage) for stage in range(len(TESTS))):
            raise ValueError("native campaign refused")
        validate_inputs(endpoint.parent, endpoint_digest, worker_digest)
        success = True
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("NATIVE_FILE_PEER_CASE_DETAIL_" + namespaces.failure_detail(error), flush=True)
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
                print("NATIVE_FILE_PEER_STATE_RETAINED", flush=True)
            if not safe:
                raise ValueError("private cleanup unverified")
        finally:
            for child in owned:
                child.close_observation()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path)
    parser.add_argument("--endpoint-sha256")
    parser.add_argument("--worker-sha256")
    parser.add_argument("--namespace-child", nargs=4, help=argparse.SUPPRESS)
    parser.add_argument("--bus-child", nargs=4, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.namespace_child is not None or args.bus_child is not None:
            if (args.namespace_child is not None and args.bus_child is not None
                    or any(value is not None for value in
                           (args.artifact_dir, args.endpoint_sha256, args.worker_sha256))):
                raise ValueError("conflicting stages")
            handler, values = ((namespace_child, args.namespace_child) if args.namespace_child
                               else (bus_child, args.bus_child))
            if values[3] not in tuple(str(index) for index in range(len(TESTS))):
                raise ValueError("fixed stage refused")
            return handler(Path(values[0]), Path(values[1]), Path(values[2]), int(values[3]))
        if args.artifact_dir is None:
            raise ValueError("explicit own-build inputs required")
        endpoint, worker = validate_inputs(
            args.artifact_dir, args.endpoint_sha256, args.worker_sha256)
        if (signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
                or not managed.fixed_tool(Path("/usr/bin/unshare"), managed.UNSHARE_SHA256)
                or not managed.fixed_tool(Path("/usr/bin/bwrap"), managed.BWRAP_SHA256)
                or any(shutil.which(name) is None for name in
                       ("dbus-run-session", "gdbus", "gnome-keyring-daemon"))):
            raise ValueError("prepared tools required")
        campaign(endpoint, worker, args.endpoint_sha256, args.worker_sha256)
        print("NATIVE_FILE_PEER_PROCESS_RUN_OK", flush=True)
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("NATIVE_FILE_PEER_DETAIL_" + namespaces.failure_detail(error), flush=True)
        print("NATIVE_FILE_PEER_PROCESS_FAILED", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
