#!/usr/bin/env python3
"""Fixed own-build namespace-death evidence; no production or recovery permit.

Only disposable state, our unreaped launcher and its reserved group are mutable.
Namespace-init pidfds are observations, never signal/reap capabilities. Prepared
host and cooperative same-UID assumptions match the managed-dispatch runner.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

try:
    from scripts import run_native_managed_dispatch_tests as managed
except ModuleNotFoundError:
    import run_native_managed_dispatch_tests as managed

custody = managed.custody
OWNERS = ("first", "recovered")
PHASES = ("cut", "verify")
LOSSES = ("launcher-kill", "deadline")
CUT = "native-managed-namespace-cut.ready"
CUT_PENDING = "native-managed-namespace-cut.pending"
CUT_BYTES = b"native-managed-namespace-cut-v1\n"
EXPECTED = "native-managed-namespace.expected"
VERIFIED = "native-managed-namespace-verified.ready"
VERIFIED_BYTES = b"native-managed-namespace-verified-v1\n"
START_BOUND = 60
EXIT_BOUND = 5
DEADLINE_BOUND = 0.1
CHILD_BOUND = 90


def failure_detail(error: Exception) -> str:
    """Fixed parent-only diagnostics; never relay exception text or child output."""
    if type(error) is ValueError and len(error.args) == 1 and type(error.args[0]) is str:
        detail = {
            "private init child unavailable": "INIT_CHILD_UNAVAILABLE",
            "private init command unavailable": "INIT_COMMAND_UNAVAILABLE",
            "private init identity refused": "INIT_IDENTITY_REFUSED",
            "process observation refused": "PROCESS_OBSERVATION_REFUSED",
            "private pending cut unavailable": "PENDING_CUT_UNAVAILABLE",
            "pending worker unavailable": "PENDING_WORKER_UNAVAILABLE",
            "parent death containment refused": "PARENT_CONTAINMENT_REFUSED",
            "private deadline did not expire": "DEADLINE_NOT_EXPIRED",
            "private namespace death refused": "NAMESPACE_DEATH_REFUSED",
            "native restart evidence refused": "RESTART_EVIDENCE_REFUSED",
            "private cleanup unverified": "CLEANUP_UNVERIFIED",
            "private child ownership lost": "OWNERSHIP_LOST",
            "process observation bound exceeded": "PROCESS_OBSERVATION_BOUND",
            "private init poll refused": "INIT_POLL_REFUSED",
        }.get(error.args[0])
        if detail is not None:
            return detail
    return managed.failure_detail(error)


def fixed_selector(owner: str, phase: str) -> str:
    if owner not in OWNERS or phase not in PHASES:
        raise ValueError("fixed stage refused")
    return (managed.TEST_NAME.rsplit("::", 1)[0]
            + f"::namespace_loss_tests::native_namespace_{phase}_{owner}")


def expected_record(root: Path) -> bytes:
    path = root / "tests" / EXPECTED
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1
                or metadata.st_size != 64):
            raise ValueError("private expectation refused")
        data = stream.read(65)
        if len(data) != 64:
            raise ValueError("private expectation refused")
        return data


def child_context(root: Path, endpoint: Path, worker: Path, owner: str,
                  phase: str, *, before_bus: bool) -> None:
    fixed_selector(owner, phase)
    inputs = managed.validate_inputs(endpoint.parent, *(os.environ.get(key) for key in managed.DIGEST_KEYS))
    context = (managed.pre_bus_context(root) if before_bus else custody._validate_child_paths(
        root, root / "tests", root / "runtime", root / "private-marker"))
    if inputs != (endpoint, worker) or not context:
        raise ValueError("private context refused")
    if os.path.lexists(root / "tests" / VERIFIED):
        raise ValueError("preexisting evidence refused")
    if phase == "cut":
        if any(os.path.lexists(root / "tests" / name) for name in (CUT, CUT_PENDING, EXPECTED)):
            raise ValueError("preexisting evidence refused")
    elif not custody._read_restart_request(root / "tests" / CUT, CUT_BYTES):
        raise ValueError("private cut required")
    else:
        expected_record(root)


def init_command(root: Path, endpoint: Path, worker: Path, owner: str, phase: str) -> list[str]:
    fixed_selector(owner, phase)
    return [sys.executable, str(Path(__file__).resolve()), "--namespace-child",
            str(root), str(endpoint), str(worker), owner, phase]


def namespace_command(root: Path, endpoint: Path, worker: Path, owner: str, phase: str) -> list[str]:
    return ["/usr/bin/unshare", "--user", "--map-current-user", "--mount",
            "--propagation", "private", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
            *init_command(root, endpoint, worker, owner, phase)]


def bounded_proc(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("process observation bound exceeded")
    return data


def init_exited(descriptor: int, seconds: float) -> bool:
    if (type(descriptor) is not int or descriptor < 0 or type(seconds) not in (int, float)
            or not 0 <= seconds <= EXIT_BOUND):
        raise ValueError("process observation refused")
    poller = select.poll()
    poller.register(descriptor, select.POLLIN)
    events = poller.poll(int(seconds * 1000))
    if not events:
        return False
    # pidfd_open(2): termination is readable; a reaped task reports hangup.
    # These are admitted pidfds, not arbitrary descriptors. Neither observation
    # supplies signal/reap authority over the discovered namespace-init PID.
    if (len(events) != 1 or events[0][0] != descriptor
            or not events[0][1] & (select.POLLIN | select.POLLHUP)
            or events[0][1] & ~(select.POLLIN | select.POLLHUP)):
        raise ValueError("private init poll refused")
    return True


def fixed_workers() -> int:
    count = 0
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            args = [arg for arg in bounded_proc(entry / "cmdline", 16384).split(b"\0") if arg]
        except FileNotFoundError:
            continue
        count += bool(args == [b"/worker", b"--worker-v1"] or
                      (b"--ro-bind-data" in args and args[-2:] == [b"/worker", b"--worker-v1"]))
    return count


def wait_absent() -> None:
    deadline = time.monotonic() + EXIT_BOUND
    while fixed_workers():
        if time.monotonic() >= deadline:
            raise ValueError("fixed worker survived")
        time.sleep(0.01)


class OwnedNamespace:
    """One private never-auto-reaped launcher; discovered init is read-only."""

    def __init__(self, root: Path, endpoint: Path, worker: Path, owner: str,
                 phase: str, environment: dict[str, str]):
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise ValueError("private child policy refused")
        self.expected_init = init_command(root, endpoint, worker, owner, phase)
        self.init = None
        self.reaped = False
        self.reserved = True
        self.status = None
        self.child = subprocess.Popen(namespace_command(root, endpoint, worker, owner, phase),
            env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True)

    def exit_observation(self):
        # No poll()/wait() here: WNOWAIT retains our leader's PID/PGID reservation.
        if (not self.reserved or type(self.child.pid) is not int or self.child.pid <= 1
                or self.child.returncode is not None):
            self.reserved = False
            raise ValueError("private child ownership lost")
        try:
            return os.waitid(os.P_PID, self.child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            self.reserved = False
            raise ValueError("private child ownership lost") from None

    def observe_init(self) -> None:
        deadline = time.monotonic() + EXIT_BOUND
        child_seen = False
        while self.exit_observation() is None:
            children = bounded_proc(Path(f"/proc/{self.child.pid}/task/{self.child.pid}/children"), 64).split()
            if len(children) == 1 and children[0].isdigit():
                child_seen = True
                pid = int(children[0])
                if pid <= 1:
                    raise ValueError("process observation refused")
                try:
                    command = bounded_proc(Path(f"/proc/{pid}/cmdline"), 4096)
                    expected = b"\0".join(os.fsencode(arg) for arg in self.expected_init) + b"\0"
                    if command == expected:
                        status = bounded_proc(Path(f"/proc/{pid}/status"), 16384)
                        namespace_ids = [line.split()[1:] for line in status.splitlines() if line.startswith(b"NSpid:")]
                        if len(namespace_ids) != 1 or len(namespace_ids[0]) < 2 or namespace_ids[0][-1] != b"1":
                            raise ValueError("private init identity refused")
                        descriptor = os.pidfd_open(pid)
                        try:
                            # Parent reservation + exact child relation + repeated
                            # cmdline check bind observation, never signal authority.
                            if (bounded_proc(Path(f"/proc/{self.child.pid}/task/{self.child.pid}/children"), 64).split()
                                    != children or bounded_proc(Path(f"/proc/{pid}/cmdline"), 4096) != expected
                                    or os.get_inheritable(descriptor)):
                                raise ValueError("process observation refused")
                            self.init = descriptor
                            return
                        except BaseException:
                            os.close(descriptor)
                            raise
                except FileNotFoundError:
                    pass
            if time.monotonic() >= deadline:
                break
            time.sleep(0.01)
        raise ValueError("private init command unavailable" if child_seen else "private init child unavailable")

    def stop_and_reap(self) -> None:
        if self.reaped:
            return
        self.exit_observation()  # Refuse all signaling if another reaper lost our reservation.
        try:
            os.killpg(self.child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            self.status = self.child.wait(timeout=EXIT_BOUND)
            self.reaped = True
            self.reserved = False

    def proven_dead(self) -> bool:
        return self.reaped and self.init is not None and init_exited(self.init, EXIT_BOUND)

    def close_observation(self) -> None:
        if self.init is not None:
            os.close(self.init)
            self.init = None


def wait_cut(namespace: OwnedNamespace, root: Path) -> bytes:
    deadline = time.monotonic() + START_BOUND
    while namespace.exit_observation() is None:
        if custody._read_restart_request(root / "tests" / CUT, CUT_BYTES):
            expected = expected_record(root)
            if namespace.exit_observation() is not None or namespace.init is None or init_exited(namespace.init, 0):
                break
            return expected
        if time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    raise ValueError("private pending cut unavailable")


def force_loss(namespace: OwnedNamespace, mode: str) -> None:
    if mode not in LOSSES or namespace.exit_observation() is not None or namespace.init is None:
        raise ValueError("fixed loss refused")
    if fixed_workers() == 0:
        raise ValueError("pending worker unavailable")
    if mode == "launcher-kill":
        os.kill(namespace.child.pid, signal.SIGKILL)
        custody._wait_unreaped(namespace.child.pid, EXIT_BOUND)
        exit_info = namespace.exit_observation()
        if (exit_info is None or exit_info.si_code != os.CLD_KILLED
                or exit_info.si_status != signal.SIGKILL or not init_exited(namespace.init, EXIT_BOUND)):
            raise ValueError("parent death containment refused")
        # This observation precedes fallback group cleanup: it cannot get credit
        # from that later signal. The init pidfd must already report termination.
        wait_absent()
    else:
        try:
            custody._wait_unreaped(namespace.child.pid, DEADLINE_BOUND)
        except subprocess.TimeoutExpired:
            return  # The real deadline expired while the pending child stayed live.
        raise ValueError("private deadline did not expire")


def remove_dead_bus(root: Path) -> None:
    metadata = (root / "bus").lstat()
    if (not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1):
        raise ValueError("private dead bus refused")
    (root / "bus").unlink()


def run_case(root: Path, endpoint: Path, worker: Path, owner: str, mode: str,
             environment: dict[str, str], owned: list[OwnedNamespace]) -> None:
    cut = OwnedNamespace(root, endpoint, worker, owner, "cut", environment)
    owned.append(cut)
    try:
        cut.observe_init()
        print("NATIVE_NAMESPACE_LOSS_CUT_INIT_OBSERVED", flush=True)
        expected = wait_cut(cut, root)
        print("NATIVE_NAMESPACE_LOSS_PENDING_CUT_OBSERVED", flush=True)
        force_loss(cut, mode)
        print("NATIVE_NAMESPACE_LOSS_FORCED_LOSS_OBSERVED", flush=True)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("NATIVE_NAMESPACE_LOSS_CUT_DETAIL_" + failure_detail(error), flush=True)
        raise
    finally:
        try:
            cut.stop_and_reap()
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print("NATIVE_NAMESPACE_LOSS_CUT_REAP_DETAIL_" + failure_detail(error), flush=True)
            raise
    print("NATIVE_NAMESPACE_LOSS_CUT_LAUNCHER_REAPED", flush=True)
    if cut.status != -signal.SIGKILL or not cut.proven_dead():
        raise ValueError("private namespace death refused")
    print("NATIVE_NAMESPACE_LOSS_CUT_DEATH_CONFIRMED", flush=True)
    wait_absent()
    if os.path.lexists(root / "tests" / VERIFIED) or expected_record(root) != expected:
        raise ValueError("preexisting evidence refused")
    remove_dead_bus(root)
    verify = OwnedNamespace(root, endpoint, worker, owner, "verify", environment)
    owned.append(verify)
    try:
        verify.observe_init()
        print("NATIVE_NAMESPACE_LOSS_VERIFY_INIT_OBSERVED", flush=True)
        custody._wait_unreaped(verify.child.pid, START_BOUND)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("NATIVE_NAMESPACE_LOSS_VERIFY_DETAIL_" + failure_detail(error), flush=True)
        raise
    finally:
        try:
            verify.stop_and_reap()
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print("NATIVE_NAMESPACE_LOSS_VERIFY_REAP_DETAIL_" + failure_detail(error), flush=True)
            raise
    if (verify.status != 0 or not verify.proven_dead()
            or not custody._read_restart_request(root / "tests" / VERIFIED, VERIFIED_BYTES)
            or expected_record(root) != expected):
        raise ValueError("native restart evidence refused")
    wait_absent()


def namespace_child(root: Path, endpoint: Path, worker: Path, owner: str, phase: str) -> int:
    if os.getpid() != 1:
        raise ValueError("private PID namespace required")
    child_context(root, endpoint, worker, owner, phase, before_bus=True)
    command = ["/usr/bin/dbus-run-session", f"--config-file={root / 'dbus.conf'}", "--",
               sys.executable, str(Path(__file__).resolve()), "--bus-child",
               str(root), str(endpoint), str(worker), owner, phase]
    return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=CHILD_BOUND).returncode


def bus_child(root: Path, endpoint: Path, worker: Path, owner: str, phase: str) -> int:
    child_context(root, endpoint, worker, owner, phase, before_bus=False)
    expected = b"\0".join(os.fsencode(arg) for arg in init_command(root, endpoint, worker, owner, phase)) + b"\0"
    if bounded_proc(Path("/proc/1/cmdline"), 4096) != expected:
        raise ValueError("namespace identity refused")
    daemon, gdbus = shutil.which("gnome-keyring-daemon"), shutil.which("gdbus")
    if daemon is None or gdbus is None:
        raise ValueError("prepared tools required")
    control = root / "runtime" / f"keyring-{phase}"
    control.mkdir(mode=0o700)
    if not custody._control_socket_path_fits(control):
        raise ValueError("private control refused")
    environment = managed.private_env(root)
    environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={root / 'bus'}"
    daemon_process = subprocess.Popen([daemon, "--foreground", "--unlock", "--components=secrets",
        f"--control-directory={control}"], env=environment, stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert daemon_process.stdin is not None
        daemon_process.stdin.write(b"wobbegong-disposable-custody-password\n")
        daemon_process.stdin.close()
        if not custody._wait_for_secret_service(gdbus):
            raise ValueError("private service unavailable")
        environment.update({"WOBBEGONG_RUN_NATIVE_RECOVERY_TEST": "1",
            "WOBBEGONG_RUN_NATIVE_NAMESPACE_LOSS_TEST": "1", "WOBBEGONG_PROXY_WORKER_ARTIFACT": str(worker)})
        result = subprocess.run([str(endpoint), "--exact", fixed_selector(owner, phase), "--test-threads=1"],
            env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=CHILD_BOUND)
        return 0 if phase == "verify" and result.returncode == 0 else 1
    finally:
        if daemon_process.poll() is None:
            daemon_process.terminate()
            try:
                daemon_process.wait(timeout=EXIT_BOUND)
            except subprocess.TimeoutExpired:
                daemon_process.kill()
                daemon_process.wait(timeout=EXIT_BOUND)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path)
    parser.add_argument("--endpoint-sha256")
    parser.add_argument("--worker-sha256")
    parser.add_argument("--namespace-child", nargs=5, help=argparse.SUPPRESS)
    parser.add_argument("--bus-child", nargs=5, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.namespace_child is not None or args.bus_child is not None:
            if (args.namespace_child is not None and args.bus_child is not None
                    or any(value is not None for value in (args.artifact_dir, args.endpoint_sha256, args.worker_sha256))):
                raise ValueError("conflicting stages")
            handler, values = ((namespace_child, args.namespace_child) if args.namespace_child
                               else (bus_child, args.bus_child))
            return handler(*(Path(value) for value in values[:3]), *values[3:])
        if args.artifact_dir is None:
            raise ValueError("explicit own-build inputs required")
        endpoint, worker = managed.validate_inputs(args.artifact_dir, args.endpoint_sha256, args.worker_sha256)
        if (signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
                or not managed.fixed_tool(Path("/usr/bin/unshare"), managed.UNSHARE_SHA256)
                or not managed.fixed_tool(Path("/usr/bin/bwrap"), managed.BWRAP_SHA256)
                or any(shutil.which(name) is None for name in ("dbus-run-session", "gdbus", "gnome-keyring-daemon"))
                or fixed_workers() != 0):
            raise ValueError("prepared tools required")
        for owner in OWNERS:
            for mode in LOSSES:
                root = Path(tempfile.mkdtemp(prefix="wbg-ns-")).resolve()
                owned = []
                try:
                    for name in ("data", "config", "cache", "state", "runtime", "tests"):
                        (root / name).mkdir(mode=0o700)
                    custody._write_restart_ack(root / "private-marker", custody.MARKER_TEXT.encode("ascii"))
                    custody._write_bus_config(root)
                    environment = managed.private_env(root)
                    environment.update(dict(zip(managed.DIGEST_KEYS,
                        (args.endpoint_sha256, args.worker_sha256), strict=True)))
                    run_case(root, endpoint, worker, owner, mode, environment, owned)
                    managed.validate_inputs(args.artifact_dir, args.endpoint_sha256, args.worker_sha256)
                    print("NATIVE_NAMESPACE_LOSS_" + owner.upper() + "_" + mode.replace("-", "_").upper() + "_OK", flush=True)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    # Record the original bounded failure before final cleanup
                    # can raise a different refusal. Neither label earns credit.
                    print("NATIVE_NAMESPACE_LOSS_CASE_DETAIL_" + failure_detail(error), flush=True)
                    raise
                finally:
                    try:
                        try:
                            safe = all(namespace.proven_dead() for namespace in owned) and fixed_workers() == 0
                        except (OSError, ValueError) as error:
                            print("NATIVE_NAMESPACE_LOSS_CLEANUP_DETAIL_" + failure_detail(error), flush=True)
                            safe = False
                        if safe:
                            shutil.rmtree(root)
                        else:
                            print("NATIVE_NAMESPACE_LOSS_STATE_RETAINED", flush=True)
                            raise ValueError("private cleanup unverified")
                    finally:
                        for namespace in owned:
                            namespace.close_observation()
        print("NATIVE_NAMESPACE_LOSS_RUN_OK")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("NATIVE_NAMESPACE_LOSS_DETAIL_" + failure_detail(error), flush=True)
        print("NATIVE_NAMESPACE_LOSS_FAILED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
