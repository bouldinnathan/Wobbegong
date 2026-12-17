"""Full normal-program ceremony, confined to the native-parent private root.

Only public dummy input is generated. No installed policy, real account, ambient
keyring or application hook is used. Private identities and receipts are never
emitted; the fresh bounded counter directory is retained by the external runner.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import select
import signal
import stat
import time

CEREMONY = "authenticated-unlock-lock"
BUS = "unix:path=/run/wbg/custody/bus"
PROMPT_TITLE = "Wobbegong — local authentication".encode("utf-8")


class _PromptNotExecutedYet(ValueError):
    """A child exists, but has not supplied the required executable witness."""


def _ledger(data: bytes, uid: int) -> tuple[int, int]:
    if (len(data) != 68 or data[:16] != b"WBGAUTHATTEMPT01"
            or data[16:20] != uid.to_bytes(4, "big")
            or hashlib.sha256(data[:36]).digest() != data[36:]):
        raise ValueError("counter witness refused")
    last, following = int.from_bytes(data[20:28], "big"), int.from_bytes(data[28:36], "big")
    if (last, following) != (0, 0) and (last == 0 or following - last != 30_000_000_000):
        raise ValueError("counter witness interval refused")
    return last, following


class Authentication:
    def __init__(self, owner):
        self.owner = owner
        self.connection = None
        self.counter = None
        self.prompt_pid = None
        self.prompt_fd = None
        self.prompt_digest = None
        self.custody_name = None
        self.charged_record = None
        self.prompt_scans = 0

    def _file(self, path: Path, content: bytes, mode: int = 0o600):
        with path.open("xb") as stream:
            stream.write(content)
        path.chmod(mode)
        os.chown(path, self.owner.uid, self.owner.gid)

    def _success(self, child, seconds: float = 5):
        self.owner.pump(lambda: self.owner.observation(child) is not None, seconds)
        outcome = self.owner.observation(child)
        if outcome.si_code != os.CLD_EXITED or outcome.si_status != 0:
            raise ValueError("owned fixture process refused")

    def start(self):
        import dbus
        owner = self.owner
        owner.phase = "custody-service"
        root = Path("/run/wbg/custody")
        root.mkdir(mode=0o700)
        os.chown(root, owner.uid, owner.gid)
        for name in ("data", "config", "cache", "state", "runtime", "tests"):
            (root / name).mkdir(mode=0o700)
            os.chown(root / name, owner.uid, owner.gid)
        self._file(root / "private-marker", b"wobbegong-native-custody-private-v1\n")
        # Only this newly allocated private socket exists in this network/root.
        self._file(root / "dbus.conf", (
            '<busconfig><type>session</type><listen>' + BUS + '</listen><auth>EXTERNAL</auth>'
            '<policy context="default"><allow user="*"/><allow own="*"/>'
            '<allow send_destination="*"/><allow receive_sender="*"/></policy></busconfig>'
        ).encode("ascii"))
        daemon = owner.spawn(["/usr/bin/dbus-daemon", "--nofork", "--nopidfile",
            "--config-file=/run/wbg/custody/dbus.conf"], user=True)
        owner.pump(lambda: (root / "bus").exists() or owner.observation(daemon) is not None)
        env = {"PATH": "/usr/bin", "DBUS_SESSION_BUS_ADDRESS": BUS,
               "WOBBEGONG_NATIVE_CUSTODY_FIXTURE": "1",
               "WOBBEGONG_NATIVE_TEST_ROOT": str(root / "tests")}
        env.update({"XDG_" + name.upper() + ("_DIR" if name == "runtime" else "_HOME"): str(root / name)
                    for name in ("data", "config", "cache", "state", "runtime")})
        service = owner.spawn(["/usr/bin/python3", "-B", "/app/native_secret_service_fixture.py", str(root)],
                              user=True, environment=env)
        self.connection = dbus.bus.BusConnection(BUS)
        owner.pump(lambda: self._call("NameHasOwner", "org.freedesktop.secrets")
                   or owner.observation(service) is not None)
        if not self._call("NameHasOwner", "org.freedesktop.secrets"):
            raise ValueError("synthetic key custody unavailable")
        owner.phase = "counter-provision"
        self._success(owner.spawn(["/app/wobbegong-native-attempt-service", "provision", str(owner.uid)]))
        if self.counter_record() != (0, 0):
            raise ValueError("counter did not provision empty")
        owner.phase = "counter-service"
        self.counter = owner.spawn(["/app/wobbegong-native-attempt-service", "serve"])
        owner.pump(lambda: Path("/run/wobbegong-attempts-v1/attempt.sock").exists()
                   or owner.observation(self.counter) is not None)
        if owner.observation(self.counter) is not None:
            raise ValueError("counter did not become live")

    def _call(self, method: str, *arguments):
        if self.connection is None or time.monotonic() >= self.owner.deadline:
            raise ValueError("private custody observer unavailable")
        result = self.connection.get_object("org.freedesktop.DBus", "/org/freedesktop/DBus",
            introspect=False).get_dbus_method(method, "org.freedesktop.DBus")(
                *arguments, timeout=min(1, self.owner.deadline - time.monotonic()))
        if time.monotonic() >= self.owner.deadline:
            raise ValueError("private observer deadline")
        return result

    def counter_record(self) -> tuple[int, int]:
        path = Path(f"/var/lib/wobbegong-attempts-v1/account-{self.owner.uid}.v1")
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size != 68):
                raise ValueError("counter witness shape refused")
            return _ledger(stream.read(69), self.owner.uid)

    def profile(self, action: str):
        if action not in ("seed", "reopen"):
            raise ValueError("profile helper action refused")
        self.owner.phase = "profile-" + action
        self._success(self.owner.spawn(["/app/profile-fixture", action], user=True,
            environment={"PATH": "/usr/bin", "DBUS_SESSION_BUS_ADDRESS": BUS}), 9)
        if action == "seed":
            with Path("/run/wbg/configuration").open("rb") as stream:
                content = stream.read(24577)
            matches = re.findall(rb"(?m)^slot1=open-existing:1:1:([0-9a-f]{64}):/run/wbg/profile\.db$", content)
            if len(content) > 24576 or len(matches) != 1:
                raise ValueError("seed did not publish existing profile")
            self.custody_name = "org.wobbegong.Repository.h" + matches[0].decode("ascii")
        self.owner.pump(lambda: not self.held())

    def held(self) -> bool:
        if self.custody_name is None:
            raise ValueError("custody handle not established")
        return bool(self._call("NameHasOwner", self.custody_name))

    def pin_prompt(self, pid: int):
        from native_profile_launcher_fixture import _process_status
        owner = self.owner
        if self.prompt_pid is not None and pid != self.prompt_pid:
            raise ValueError("authentication prompt changed")
        descriptor = os.pidfd_open(pid) if self.prompt_fd is None else self.prompt_fd
        try:
            with open(f"/proc/{pid}/status", encoding="ascii") as stream:
                _process_status(stream.read(16385), pid, owner.parent.pid, owner.uid)
            if self.prompt_fd is None:
                with open(f"/proc/{pid}/exe", "rb") as stream:
                    content = stream.read(64 * 1024 * 1024 + 1)
                if len(content) > 64 * 1024 * 1024:
                    raise ValueError("authentication prompt executable differs")
                if hashlib.sha256(content).hexdigest() != self.prompt_digest:
                    raise _PromptNotExecutedYet("authentication prompt executable not yet witnessed")
            if select.select([descriptor], [], [], 0)[0] or owner.observation(owner.parent) is not None:
                raise ValueError("authentication prompt or parent retired")
            self.prompt_pid, self.prompt_fd = pid, descriptor
        except BaseException:
            if self.prompt_fd is None:
                os.close(descriptor)
            raise

    def find_prompt(self) -> bool:
        # The source binds the original GUI, not the separate password process.
        # Observe exact parent's bounded thread-child lists instead of inventing
        # a login1 query the real program need not make.
        owner = self.owner
        if self.prompt_pid is not None:
            self.pin_prompt(self.prompt_pid)
            return True
        if owner.observation(owner.parent) is not None:
            owner.phase = "unlock-parent-exited"
            raise ValueError("parent exited before authentication prompt")
        self.prompt_scans += 1
        if self.prompt_scans > 512:
            raise ValueError("prompt discovery bound")
        children = set()
        for count, task in enumerate(Path(f"/proc/{owner.parent.pid}/task").iterdir()):
            if count >= 64 or not task.name.isdecimal():
                raise ValueError("parent thread discovery bound")
            with (task / "children").open("r", encoding="ascii") as stream:
                text = stream.read(513)
            if len(text) > 512 or any(not field.isdecimal() for field in text.split()):
                raise ValueError("child discovery refused")
            children.update(map(int, text.split()))
        if len(children) > 8:
            raise ValueError("parent child discovery bound")
        for pid in children - {owner.client_pid}:
            try:
                self.pin_prompt(pid)
            except _PromptNotExecutedYet:
                # fork/exec is observable. No identity is retained or accepted
                # until the exact prompt bytes match; the original scan count
                # and discovery deadline still bound every retry.
                continue
            except PermissionError:
                owner.phase = "prompt-observer-denied"
                raise
            except ValueError as error:
                if str(error) == "authentication prompt executable differs":
                    owner.phase = "prompt-candidate-executable"
                else:
                    owner.phase = "prompt-candidate-identity"
                raise
        return self.prompt_pid is not None

    def _pause(self, seconds: float = .3):
        end = time.monotonic() + seconds
        self.owner.pump(lambda: time.monotonic() >= end, seconds + .2)
        outcome = self.owner.observation(self.owner.parent)
        if outcome is not None:
            stage = self.owner.phase
            self.owner.phase = ({"profile-list": "profile-list-parent-exited",
                "select": "select-parent-exited", "unlock": "unlock-parent-exited",
                "prompt-scene": "prompt-parent-exited", "prompt-submit": "prompt-submit-parent-exited",
                "custody-acquire": "custody-parent-exited", "ui-lock": "ui-lock-parent-exited",
                "ceremony-retire": "ceremony-retire-parent-exited"}.get(stage, "navigation-parent-exited"))
            if stage in ("ui-lock-navigation", "ui-lock-activation"):
                orderly = outcome.si_code == os.CLD_EXITED and outcome.si_status == 0
                self.owner.phase = stage + ("-parent-retired" if orderly else "-parent-failed")
            raise ValueError("parent exited during navigation")
        self.owner.pin_client(self.owner.client_pid)

    def prompt_ticks(self) -> int:
        self.pin_prompt(self.prompt_pid)
        with open(f"/proc/{self.prompt_pid}/task/{self.prompt_pid}/stat", encoding="ascii") as stream:
            text = stream.read(4097)
        fields = text.rpartition(") ")[2].split()
        if (len(text) > 4096 or not text.startswith(str(self.prompt_pid) + " (")
                or len(fields) < 22 or fields[1] != str(self.owner.parent.pid)
                or not all(re.fullmatch(r"[0-9]+", fields[i]) for i in (11, 12))):
            raise ValueError("prompt accounting identity refused")
        self.pin_prompt(self.prompt_pid)
        return int(fields[11]) + int(fields[12])

    def _input(self, action: int, *, prompt: bool = False):
        pid = self.prompt_pid if prompt else self.owner.client_pid
        if self.owner.request_input(pid, action) != b"K":
            raise ValueError("exact ceremony input refused")
        self._pause(.1)

    def public_frame(self, index: int, environment):
        # Optional owned diagnostics of the fixed public profile UI only.
        # Never capture a password prompt, private projection or ambient desktop.
        root = Path("/captures")
        if not root.exists():
            return
        original_phase = self.owner.phase
        self.owner.phase = "public-frame"
        after_prompt = (index in (3, 4) and self.prompt_fd is not None
                        and bool(select.select([self.prompt_fd], [], [], 0)[0])
                        and self.charged_record is not None
                        and self.charged_record[0] > 0
                        and self.counter_record() == self.charged_record
                        and self.held())
        if not after_prompt:
            raise ValueError("public frame boundary refused")
        holder = self._call("GetNameOwner", self.custody_name)
        if int(self._call("GetConnectionUnixProcessID", holder)) != self.owner.parent.pid:
            raise ValueError("public frame custody owner differs")
        self.owner.pin_client(self.owner.client_pid)
        destination = root / str(index)
        destination.mkdir(mode=0o700)
        os.chown(destination, self.owner.uid, self.owner.gid)
        env = dict(environment, XDG_PICTURES_DIR=str(destination))
        # The 960x600 SHM framebuffer itself needs 2,304,000 bytes; FSIZE also
        # covers that anonymous backing file. Each final PNG stays <=256 KiB.
        child = self.owner.spawn(["/usr/bin/prlimit", "--fsize=4194304:4194304", "--",
            "/app/screenshooter", "--buffer-type=shm", "--source-type=framebuffer"],
            user=True, environment=env, directory=str(destination))
        self._success(child, 2)
        self.owner.phase = "public-frame-output"
        files = list(destination.iterdir())
        if len(files) != 1:
            raise ValueError("public frame count differs")
        info = files[0].lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner.uid or info.st_nlink != 1
                or not 0 < info.st_size <= 262144 or files[0].suffix != ".png"):
            raise ValueError("public frame output refused")
        self.owner.phase = original_phase

    def ceremony(self, observer_env):
        from native_profile_launcher_fixture import _scene_has_view
        owner = self.owner
        owner.phase = "profile-list"
        self._pause(.5)
        if owner.request_input(owner.parent.pid, 3) != b"R":
            raise ValueError("wrong-process input accepted")
        # Startup has no profile references. First explicitly request the list.
        self._input(1)
        self._input(3)
        self._pause(.5)
        owner.phase = "select"
        self._input(1)
        self._input(1)
        self._input(3)
        self._pause(2)
        owner.phase = "unlock"
        # Selection temporarily disables its button and clears keyboard focus.
        # The enabled actions now begin with Refresh followed by Unlock.
        self._input(1)
        self._input(1)
        self._input(3)
        try:
            owner.pump(self.find_prompt, 5)
        except Exception:
            if owner.phase == "unlock" and self.prompt_pid is None and owner.observation(owner.parent) is None:
                owner.phase = "unlock-debited" if self.counter_record()[0] else "unlock-no-debit"
            raise
        if self.prompt_pid is None:
            raise ValueError("normal authentication prompt absent")
        owner.phase = "prompt-scene"
        started = time.monotonic()
        initial_ticks = self.prompt_ticks()
        # Share the profile window's eight-second observation ceiling. This
        # does not renew any application startup, credential or global clock.
        until = min(owner.deadline, time.monotonic() + 8)
        seen = False
        scene = b""
        for _ in range(8):
            if time.monotonic() >= until:
                break
            try:
                self.pin_prompt(self.prompt_pid)
            except Exception:
                if select.select([self.prompt_fd], [], [], 0)[0]:
                    owner.phase = "prompt-exited-debited" if self.counter_record()[0] else "prompt-exited-no-debit"
                raise
            try:
                scene = owner.capture(["/app/weston/bin/weston-debug", "scene-graph"], observer_env, deadline=until)
            except Exception:
                if time.monotonic() >= owner.deadline:
                    owner.phase = "prompt-fixture-deadline"
                elif time.monotonic() >= until:
                    owner.phase = "prompt-observer-deadline"
                elif len(owner.children) >= 48:
                    owner.phase = "prompt-observer-child-bound"
                else:
                    owner.phase = "prompt-scene-observer"
                raise
            if _scene_has_view(scene, self.prompt_pid, PROMPT_TITLE):
                seen = True
                break
            if time.monotonic() + 1 >= until:
                break
            self._pause(.65)
        if not seen:
            if PROMPT_TITLE in scene:
                owner.phase = "prompt-title-only"
            elif f"PID {self.prompt_pid},".encode("ascii") in scene:
                owner.phase = "prompt-pid-only"
            else:
                owner.phase = "prompt-no-toplevel"
                with open(f"/proc/{self.prompt_pid}/status", encoding="ascii") as stream:
                    status = stream.read(16385)
                if len(status) <= 16384:
                    threads = re.findall(r"(?m)^Threads:\s+([0-9]+)$", status)
                    if threads == ["1"]:
                        owner.phase = "prompt-single-thread"
                    elif len(threads) == 1:
                        owner.phase = "prompt-multithread"
                final_ticks = self.prompt_ticks()
                if (final_ticks - initial_ticks) / os.sysconf("SC_CLK_TCK") > .7 * (time.monotonic() - started):
                    owner.phase = "prompt-no-toplevel-busy"
            raise ValueError("exact authentication prompt not mapped")
        self._pause(.3)
        owner.phase = "prompt-submit"
        self.pin_prompt(self.prompt_pid)
        self._input(4, prompt=True)
        owner.phase = "custody-acquire"
        owner.pump(self.held, 6)
        held_by = self._call("GetNameOwner", self.custody_name)
        if int(self._call("GetConnectionUnixProcessID", held_by)) != owner.parent.pid:
            raise ValueError("custody held by a different process")
        self.charged_record = self.counter_record()
        if self.charged_record[0] == 0:
            raise ValueError("authentication without a debit")
        owner.pump(lambda: bool(select.select([self.prompt_fd], [], [], 0)[0]))
        if Path("/pam-events").read_bytes() != b"APCD":
            raise ValueError("synthetic PAM transaction differs")
        # Custody acquisition precedes encrypted view/ACK/subscription completion.
        # This wait grants no readiness: live custody release, independent reopen
        # and subsequent orderly completion remain the acceptance witnesses.
        self._pause(5)
        self.public_frame(3, observer_env)
        owner.phase = "ui-lock-navigation"
        self._input(1)
        self._input(1)
        self.public_frame(4, observer_env)
        owner.phase = "ui-lock-activation"
        self._input(3)
        owner.phase = "ui-lock"
        owner.pump(lambda: not self.held(), 5)
        self._pause(.3)
        self.profile("reopen")
        if self.counter_record() != self.charged_record:
            raise ValueError("unexpected additional debit")
        # Explicit Close through ordinary controls after the Lock completion.
        # A successful normal parent exit below also requires encrypted drain.
        owner.phase = "ceremony-retire"
        self._input(2)
        # Close may legitimately retire the parent immediately. Its exact zero
        # exit/drain/reaping are required by the caller, not a live-parent pause.
        if owner.request_input(owner.client_pid, 3) != b"K":
            raise ValueError("exact close input refused")

    def finish(self):
        owner = self.owner
        if self.held() or self.counter_record() != self.charged_record:
            raise ValueError("ceremony state not retired")
        if self.prompt_fd is None or not select.select([self.prompt_fd], [], [], 0)[0]:
            raise ValueError("prompt retirement unobserved")
        try:
            os.waitid(os.P_PID, self.prompt_pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            pass
        else:
            raise ValueError("normal parent did not reap its prompt")
        self.counter.send_signal(signal.SIGTERM)
        self._success(self.counter)

    def close(self):
        failed = False
        if self.prompt_fd is not None:
            descriptor, self.prompt_fd = self.prompt_fd, None
            try:
                os.close(descriptor)
            except OSError:
                failed = True
        if self.connection is not None:
            connection, self.connection = self.connection, None
            try:
                connection.close()
            except Exception:
                failed = True
        if failed:
            raise ValueError("ceremony observer cleanup failed")
