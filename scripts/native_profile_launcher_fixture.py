"""Namespace-root synthetic login1 and compositor; no application test selectors."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

ADDRESS = "unix:path=/run/dbus/system_bus_socket"
SERVICE = "org.freedesktop.login1"
MANAGER = SERVICE + ".Manager"
SESSION = SERVICE + ".Session"
PROPERTIES = "org.freedesktop.DBus.Properties"
SESSION_PATH = "/org/freedesktop/login1/session/fixture"
TITLE = "Wobbegong — encrypted profiles".encode("utf-8")
MAX_CAPTURE = 65536
UNKNOWN_CLOSURE = (b"The connection closed without a confirmed outcome for your attempts. "
                   b"Reconnect and check before retrying.")
FINAL_FAILURE = b"Native profile launcher refused or stopped without confirmed orderly completion."


def _parent_feedback(output: bytes, orderly: bool) -> None:
    # These ordinary fixture cases submit no send. Require the exact fallback,
    # not merely an arbitrary nonempty diagnostic or a successful process exit.
    expected = b"" if orderly else UNKNOWN_CLOSURE + b"\n" + FINAL_FAILURE + b"\n"
    if len(output) > MAX_CAPTURE or output != expected:
        raise ValueError("parent fixed feedback differs")


CLOSE_CASES = ("window-close", "authenticated-window-close")
INPUT_CASES = ("keyboard-close", "authenticated-keyboard-close", "authenticated-unlock-lock")
AUTH_CASES = ("authenticated-window-close", "authenticated-keyboard-close", "authenticated-unlock-lock")
AUTH_PROFILE = b"synthetic unopened existing-profile fixture\n"


def _process_status(text: str, pid: int, parent: int, uid: int) -> None:
    if len(text) > 16384 or min(pid, parent, uid) <= 0:
        raise ValueError("process observation refused")
    fields = {}
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if separator and key in ("Pid", "PPid", "Uid", "NSpid", "State"):
            if key in fields:
                raise ValueError("duplicate process observation")
            fields[key] = value.split()
    if (fields.get("Pid") != [str(pid)] or fields.get("PPid") != [str(parent)]
            or fields.get("NSpid") != [str(pid)] or fields.get("Uid") != [str(uid)] * 4
            or not fields.get("State") or fields["State"][0] in ("Z", "X", "x")):
        raise ValueError("process identity refused")


def _scene_has_view(scene: bytes, pid: int, title: bytes) -> bool:
    if (not 0 < pid < 2**31 or not title or len(title) > 128
            or len(scene) > MAX_CAPTURE or not scene.endswith(b"\n") or b"\0" in scene):
        return False
    lines = scene.splitlines()
    if len(lines) > 1024 or not any(line.startswith(b"Weston scene graph at ") for line in lines):
        return False
    starts = [i for i, line in enumerate(lines) if line.startswith(b"\tView ")]
    if len(starts) > 64:
        return False
    matched = []
    for index, start in enumerate(starts):
        header = lines[start]
        observed = re.search(rb", PID ([0-9]+), surface ID [0-9]+, ", header)
        if observed is None or observed[1] != str(pid).encode("ascii") or title not in header:
            continue
        end = starts[index + 1] if index + 1 < len(starts) else len(lines)
        body = [line.strip() for line in lines[start + 1:end]]
        # A named view alone may be unmapped or have no attached image. These
        # observations are compositor-side only, not physical pixel attestation.
        mapped = not any(line in (b"[view is not mapped!]", b"[surface is not mapped!]",
                                 b"[buffer not available]", b"[no paint nodes]") for line in body)
        buffered = any(line in (b"SHM buffer", b"dmabuf buffer") for line in body)
        painted = any(line.startswith(b"paint node ") and line.endswith(b":") for line in body)
        matched.append(mapped and buffered and painted)
    return matched == [True]


class OwnedCase:
    def __init__(self, uid: int, gid: int, digest: str, case: str):
        self.uid, self.gid, self.digest, self.case = uid, gid, digest, case
        self.children = []
        self.parent = None
        self.parent_output = None
        self.client_pid = None
        self.client_fd = None
        self.pipes = []
        self.close_channels = []
        self.close_peer = None
        self.input_peer = None
        self.input_requests = 0
        self.input_submitted = False
        self.counter_probe = None
        self.authentication = None
        self.lookups = 0
        self.capture_bytes = 0
        self.locked = False
        self.phase = "setup"
        self.deadline = time.monotonic() + 35

    def spawn(self, command: list[str], *, user: bool = False, environment=None, output=None,
              capture_errors: bool = False, pass_fds: tuple[int, ...] = (), directory="/"):
        if len(self.children) >= 48 or time.monotonic() >= self.deadline:
            raise ValueError("fixture spawn bound")
        if user:
            command = ["/usr/bin/setpriv", "--no-new-privs", "--bounding-set=-all",
                       "--inh-caps=-all", "--ambient-caps=-all", "--clear-groups",
                       "--reuid", str(self.uid), "--regid", str(self.gid), "--", *command]
        child = subprocess.Popen(command, cwd=directory, env=environment or {"PATH": "/usr/bin"},
            stdin=subprocess.DEVNULL, stdout=output or subprocess.DEVNULL,
            stderr=output if capture_errors else subprocess.DEVNULL,
            close_fds=True, pass_fds=pass_fds, start_new_session=True)
        self.children.append(child)
        return child

    @staticmethod
    def observation(child):
        if child.returncode is not None:
            raise ValueError("child already reaped")
        return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)

    def pump(self, predicate, seconds: float = 5, *, deadline: float | None = None):
        from gi.repository import GLib
        until = min(self.deadline, time.monotonic() + seconds)
        if deadline is not None:
            until = min(until, deadline)
        while True:
            if (self.parent_output is not None
                    and os.fstat(self.parent_output.fileno()).st_size > MAX_CAPTURE):
                raise ValueError("parent output bound")
            if time.monotonic() >= until:
                raise ValueError("fixture deadline")
            ready = predicate()
            if time.monotonic() >= until:
                raise ValueError("fixture deadline")
            if ready:
                return
            # No unbounded drain if peers continuously enqueue callbacks.
            for _ in range(16):
                if time.monotonic() >= until:
                    raise ValueError("fixture deadline")
                if not GLib.MainContext.default().iteration(False):
                    break
            time.sleep(.005)

    def pin_client(self, pid: int):
        if self.parent is None or self.observation(self.parent) is not None:
            raise ValueError("parent unavailable")
        if self.client_pid is not None:
            if pid != self.client_pid or select.select([self.client_fd], [], [], 0)[0]:
                raise ValueError("client changed")
            with open(f"/proc/{pid}/status", encoding="ascii") as stream:
                _process_status(stream.read(16385), pid, self.parent.pid, self.uid)
            if select.select([self.client_fd], [], [], 0)[0] or self.observation(self.parent) is not None:
                raise ValueError("client retired during observation")
            return
        fd = os.pidfd_open(pid)
        try:
            with open(f"/proc/{pid}/status", encoding="ascii") as stream:
                _process_status(stream.read(16385), pid, self.parent.pid, self.uid)
            with open(f"/proc/{pid}/exe", "rb") as stream:
                data = stream.read(64 * 1024 * 1024 + 1)
            if len(data) > 64 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != self.digest:
                raise ValueError("client executable differs")
            if select.select([fd], [], [], 0)[0] or self.observation(self.parent) is not None:
                raise ValueError("client retired")
            self.client_pid, self.client_fd = pid, fd
        except BaseException:
            os.close(fd)
            raise

    def capture(self, command, env, *, errors: bool = False, deadline: float | None = None):
        until = min(self.deadline, time.monotonic() + 5)
        if deadline is not None:
            until = min(until, deadline)
        with tempfile.TemporaryFile() as output:
            child = self.spawn(["/usr/bin/prlimit", f"--fsize={MAX_CAPTURE}:{MAX_CAPTURE}", "--", *command],
                               user=True, environment=env, output=output,
                               capture_errors=errors)
            self.pump(lambda: self.observation(child) is not None
                      or os.fstat(output.fileno()).st_size > MAX_CAPTURE, deadline=until)
            status = self.observation(child)
            if (status is None or status.si_code != os.CLD_EXITED or status.si_status != 0
                    or os.fstat(output.fileno()).st_size > MAX_CAPTURE):
                raise ValueError("bounded observer refused")
            output.seek(0)
            captured = output.read(MAX_CAPTURE + 1)
            self.capture_bytes += len(captured)
            if (len(captured) > MAX_CAPTURE or self.capture_bytes > 2 * 1024 * 1024
                    or time.monotonic() >= until):
                raise ValueError("observer output or deadline bound")
            return captured

    def main_thread_observation(self) -> tuple[int, str]:
        if self.client_pid is None or self.client_fd is None:
            raise ValueError("exact client unavailable")
        self.pin_client(self.client_pid)
        with open(f"/proc/{self.client_pid}/task/{self.client_pid}/stat", encoding="ascii") as stream:
            text = stream.read(4097)
        with open(f"/proc/{self.client_pid}/wchan", encoding="ascii") as stream:
            waiting = stream.read(129)
        if (len(text) > 4096 or len(waiting) > 128
                or not text.startswith(str(self.client_pid) + " (") or ") " not in text):
            raise ValueError("bounded process accounting refused")
        fields = text.rpartition(") ")[2].split()
        if (len(fields) < 22 or fields[1] != str(self.parent.pid)
                or not all(re.fullmatch(r"[0-9]+", fields[i]) for i in (11, 12))):
            raise ValueError("process accounting identity refused")
        self.pin_client(self.client_pid)
        return int(fields[11]) + int(fields[12]), "futex" if waiting.startswith("futex") else "other"

    def prepare_configuration(self):
        self.phase = "prepare"
        until = min(self.deadline, time.monotonic() + 5)
        if time.monotonic() >= until:
            raise ValueError("preparation deadline")
        # Use the normal configuration-only entry point, not fixture-authored
        # custody handles. Output stays discarded; capture's file-size limit
        # would also constrain the authorized executable's bounded memfd staging.
        child = self.spawn([
            "/app/wobbegong-native-profile-launcher", "--prepare-new-profile",
            "/run/wbg/configuration", "--client", "/app/wobbegong-encrypted-profile-client",
            "--wayland", "/run/wbg/wayland-0", "--database", "/run/wbg/profile.db",
            "--authorize-client-sha256", self.digest, "--trust-configured-wayland-desktop",
        ], user=True)
        self.pump(lambda: self.observation(child) is not None, deadline=until)
        status = self.observation(child)
        if (status is None or status.si_code != os.CLD_EXITED or status.si_status != 0
                or time.monotonic() >= until):
            raise ValueError("configuration preparation refused")

    def request_window_close(self, pid: int) -> bytes:
        if self.close_peer is None or not 0 < pid < 2**31:
            raise ValueError("owned close channel unavailable")
        until = min(self.deadline, time.monotonic() + 2)
        if time.monotonic() >= until:
            raise ValueError("close request deadline")
        packet = struct.pack("!4I", 0x57424731, 1, pid, 0)
        if self.close_peer.send(packet) != len(packet):
            raise ValueError("close request incomplete")
        self.pump(lambda: bool(select.select([self.close_peer], [], [], 0)[0]), 2, deadline=until)
        reply = self.close_peer.recv(2)
        if reply not in (b"R", b"C") or time.monotonic() >= until:
            raise ValueError("close reply or deadline refused")
        return reply

    def launch_arguments(self) -> list[str]:
        ordinary = ["/app/wobbegong-native-profile-launcher", "--config", "/run/wbg/configuration",
                    "--authorize-client-sha256", self.digest, "--trust-configured-wayland-desktop"]
        if self.case not in AUTH_CASES:
            return ordinary
        self.phase = "auth-config"
        if self.authentication is not None:
            self.authentication.profile("seed")
        else:
            self.prepare_idle_authentication()
        return self.authentication_arguments(ordinary)

    def prepare_idle_authentication(self):
        # Private-namespace shape only: no valid vault, credential or Unlock.
        configuration = Path("/run/wbg/configuration")
        original = configuration.read_bytes()
        prefix = b"slot1=create-new:1:1:"
        if len(original) > 24576 or original.count(prefix) != 1:
            raise ValueError("owned preparation shape refused")
        with configuration.open("r+b") as output:
            output.write(original.replace(prefix, b"slot1=open-existing:1:1:"))
            output.truncate()
        profile = Path("/run/wbg/profile.db")
        with profile.open("xb") as output:
            output.write(AUTH_PROFILE)
        profile.chmod(0o600)
        os.chown(profile, self.uid, self.gid)
        directory = Path("/run/auth-counter")
        self.phase = "auth-service"
        directory.mkdir(mode=0o755)
        self.counter_probe = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK)
        self.counter_probe.bind(str(directory / "socket"))
        (directory / "socket").chmod(0o666)
        self.counter_probe.listen(1)

    def authentication_arguments(self, ordinary: list[str]) -> list[str]:
        programs = ("wobbegong-authentication-prompt", "wobbegong-native-authentication-worker",
                    "wobbegong-client-exec-evidence")
        paths, digests = [], []
        self.phase = "auth-program"
        for program in programs:
            path = Path("/app") / program
            with path.open("rb") as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or not 64 <= info.st_size <= 64 * 1024 * 1024:
                    raise ValueError("owned program shape refused")
                digest = hashlib.sha256()
                total = 0
                while chunk := source.read(16384):
                    total += len(chunk)
                    if total > info.st_size or time.monotonic() >= self.deadline:
                        raise ValueError("owned program bound")
                    digest.update(chunk)
                after = os.fstat(source.fileno())
                stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_ctime_ns)
                if total != info.st_size or stamp(info) != stamp(after):
                    raise ValueError("owned program changed")
            paths.append(str(path))
            digests.append(digest.hexdigest())
        counter = "/run/auth-counter\ncounter_socket=socket"
        module_pin, helper_pin = "01" * 32, "02" * 32
        if self.authentication is not None:
            self.authentication.prompt_digest = digests[0]
            counter = "/run/wobbegong-attempts-v1\ncounter_socket=attempt.sock"
            # These two private-root files were built/copied by this fixture,
            # not acquired from the host PAM installation or a release service.
            pins = []
            for filename in ("/usr/lib/security/pam_unix.so", "/usr/bin/unix_chkpwd"):
                with open(filename, "rb") as stream:
                    content = stream.read(64 * 1024 * 1024 + 1)
                if len(content) > 64 * 1024 * 1024:
                    raise ValueError("synthetic policy artifact bound")
                pins.append(hashlib.sha256(content).hexdigest())
            module_pin, helper_pin = pins
        auth = Path("/run/wbg/authentication")
        with auth.open("x", encoding="ascii") as output:
            output.write("wobbegong.native-profile-authentication.v1\n"
                + f"prompt={paths[0]}\nworker={paths[1]}\nexec_helper={paths[2]}\n"
                + f"counter_directory={counter}\n")
        auth.chmod(0o600)
        os.chown(auth, self.uid, self.gid)
        # Own-build fixture authority only; idle cases deliberately use no PAM.
        return [ordinary[0], "--authenticated-config", ordinary[2],
                "--authentication-config", str(auth), "--authorize-client-sha256", self.digest,
                "--authorize-prompt-sha256", digests[0], "--authorize-worker-sha256", digests[1],
                "--authorize-exec-sha256", digests[2], "--authorize-pam-module-sha256", module_pin,
                "--authorize-pam-helper-sha256", helper_pin, "--trust-configured-wayland-desktop",
                "--trust-configured-authentication-service"]

    def request_input(self, pid: int, action: int) -> bytes:
        # Fixed navigation, or one separately opted-in public dummy submission.
        ceremony = self.case == "authenticated-unlock-lock"
        if (self.input_peer is None or type(pid) is not int or not 1 < pid < 2**31
                or type(action) is not int or action not in ((1, 2, 3, 4) if ceremony else (1, 2, 3))
                or (action == 4 and self.input_submitted)
                or not 0 <= self.input_requests < (24 if ceremony else 8)):
            raise ValueError("owned input channel unavailable")
        until = min(self.deadline, time.monotonic() + 2)
        if time.monotonic() >= until:
            raise ValueError("input request deadline")
        packet = struct.pack("!4I", 0x57424b31, 1, pid, action)
        self.input_requests += 1
        if action == 4:
            self.input_submitted = True
        if self.input_peer.send(packet) != len(packet):
            raise ValueError("input request incomplete")
        self.pump(lambda: bool(select.select([self.input_peer], [], [], 0)[0]), 2, deadline=until)
        reply = self.input_peer.recv(2)
        if reply not in (b"R", b"K") or time.monotonic() >= until:
            raise ValueError("input reply or deadline refused")
        return reply

    def retire_input(self, compositor):
        # Peer EOF must retire the module's seat/fds. A subsequent orderly
        # compositor exit exercises its remaining destruction owner as well.
        self.phase = "input-retire"
        until = min(self.deadline, time.monotonic() + 2)
        if (self.input_peer is None or time.monotonic() >= until
                or self.observation(compositor) is not None):
            raise ValueError("input owner retired early")
        self.input_peer.shutdown(socket.SHUT_WR)
        self.pump(lambda: bool(select.select([self.input_peer], [], [], 0)[0]), 2, deadline=until)
        if self.input_peer.recv(2) != b"" or time.monotonic() >= until:
            raise ValueError("input owner did not retire on EOF")
        compositor.send_signal(signal.SIGTERM)
        self.pump(lambda: self.observation(compositor) is not None, 2, deadline=until)
        outcome = self.observation(compositor)
        if (outcome.si_code != os.CLD_EXITED or outcome.si_status != 0
                or time.monotonic() >= until):
            raise ValueError("compositor input cleanup refused")

    def cleanup(self) -> bool:
        good = True
        if self.authentication is not None:
            try:
                self.authentication.close()
            except Exception:
                good = False
        deadline = time.monotonic() + 5
        for child in reversed(self.children):
            if child.returncode is None:
                try:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                except Exception:
                    good = False
                try:
                    child.wait(timeout=max(0, deadline - time.monotonic()))
                except Exception:
                    good = False
        if self.client_fd is not None:
            fd, self.client_fd = self.client_fd, None
            try:
                os.close(fd)
            except OSError:
                good = False
        while self.pipes:
            try:
                self.pipes.pop().close()
            except OSError:
                good = False
        while self.close_channels:
            try:
                self.close_channels.pop().close()
            except OSError:
                good = False
        self.close_peer = None
        self.input_peer = None
        if self.counter_probe is not None:
            probe, self.counter_probe = self.counter_probe, None
            try:
                probe.close()
            except OSError:
                good = False
        if self.parent_output is not None:
            output, self.parent_output = self.parent_output, None
            try:
                output.close()
            except OSError:
                good = False
        return good

    def run(self):
        if os.getpid() != 1 or os.getuid() != 0 or os.stat("/").st_uid != 0:
            raise ValueError("private root required")
        from dbus.mainloop.glib import DBusGMainLoop
        DBusGMainLoop(set_as_default=True)
        import dbus
        import dbus.service

        bus_config = ("<busconfig><type>system</type><listen>" + ADDRESS +
            '</listen><auth>EXTERNAL</auth><policy context="default"><allow user="*"/>'
            '<allow own="org.freedesktop.login1"/><allow send_destination="*"/>'
            '<allow receive_sender="*"/></policy></busconfig>')
        with open("/run/dbus/fixture.conf", "x", encoding="ascii") as output:
            output.write(bus_config)
        daemon = self.spawn(["/usr/bin/dbus-daemon", "--nofork", "--nopidfile",
                             "--config-file=/run/dbus/fixture.conf"])
        self.phase = "bus"
        self.pump(lambda: Path("/run/dbus/system_bus_socket").exists()
                  or self.observation(daemon) is not None)
        connection = dbus.bus.BusConnection(ADDRESS)
        name = dbus.service.BusName(SERVICE, bus=connection, do_not_queue=True)
        state = self

        class LoginObject(dbus.service.Object):
            @dbus.service.method(MANAGER, in_signature="u", out_signature="o")
            def GetSessionByPID(self, pid):
                try:
                    if pid:
                        if (state.authentication is not None and state.client_pid is not None
                                and int(pid) != state.client_pid):
                            state.authentication.pin_prompt(int(pid))
                        else:
                            state.pin_client(int(pid))
                        state.lookups += 1
                        if state.lookups > 256:
                            raise ValueError("lookup bound")
                    return dbus.ObjectPath(SESSION_PATH)
                except (OSError, ValueError):
                    raise dbus.exceptions.DBusException("fixture refused",
                        name="org.freedesktop.DBus.Error.Failed") from None

            @dbus.service.method(MANAGER, in_signature="ssss", out_signature="h")
            def Inhibit(self, what, who, why, mode):
                if ((what, who, why, mode) != ("sleep", "Wobbegong", "Drop endpoint custody before sleep", "delay")
                        or len(state.pipes) >= 4):
                    raise dbus.exceptions.DBusException("fixture refused",
                        name="org.freedesktop.DBus.Error.Failed")
                held, peer = socket.socketpair()
                peer.setblocking(False)
                state.pipes.append(peer)
                try:
                    return dbus.types.UnixFd(held.fileno())
                finally:
                    held.close()

            @dbus.service.method(PROPERTIES, in_signature="s", out_signature="a{sv}")
            def GetAll(self, interface):
                if interface == MANAGER:
                    return {"PreparingForSleep": dbus.Boolean(False),
                            "InhibitDelayMaxUSec": dbus.UInt64(5_000_000)}
                if interface != SESSION or state.parent is None:
                    return {}
                return {"Id": "fixture", "Name": "fixture", "TimestampMonotonic": dbus.UInt64(42),
                        "Leader": dbus.UInt32(state.parent.pid), "Scope": "session-7.scope",
                        "Seat": dbus.Struct(("seat0", dbus.ObjectPath("/org/freedesktop/login1/seat/seat0"))),
                        "VTNr": dbus.UInt32(1),
                        "User": dbus.Struct((dbus.UInt32(state.uid), dbus.ObjectPath("/org/freedesktop/login1/user/fixture"))),
                        "Remote": dbus.Boolean(False), "Type": "wayland", "Class": "user",
                        "Active": dbus.Boolean(True), "State": "active",
                        "LockedHint": dbus.Boolean(state.locked), "IdleHint": dbus.Boolean(False)}

            @dbus.service.method(PROPERTIES, in_signature="ss", out_signature="v")
            def Get(self, interface, property_name):
                return self.GetAll(interface)[property_name]

            @dbus.service.signal(SESSION, signature="")
            def Lock(self):
                pass

        manager = LoginObject(name, "/org/freedesktop/login1")
        session = LoginObject(name, SESSION_PATH)
        if self.case == "authenticated-unlock-lock":
            from native_profile_authentication_fixture import Authentication
            self.authentication = Authentication(self)
            self.authentication.start()
        env = {"PATH": "/usr/bin", "XDG_RUNTIME_DIR": "/run/wbg",
               "XDG_CONFIG_HOME": "/run/wbg/config", "XDG_CACHE_HOME": "/run/wbg/cache",
               "XDG_DATA_HOME": "/run/wbg/data", "LD_LIBRARY_PATH": "/app/weston/lib:/app/weston/lib/weston",
               "WESTON_MODULE_MAP": "headless-backend.so=/app/weston/lib/libweston-15/headless-backend.so;kiosk-shell.so=/app/weston/lib/weston/kiosk-shell.so"}
        command = ["/app/weston/bin/weston", "--backend=headless", "--renderer=pixman",
            "--shell=kiosk-shell.so", "--no-config", "--socket=wayland-0", "--width=960",
            "--height=600", "--idle-time=0", "--debug"]
        compositor_env = dict(env)
        inherited = ()
        module_peer = None
        if self.case in CLOSE_CASES:
            self.close_peer, module_peer = socket.socketpair(type=socket.SOCK_SEQPACKET)
            self.close_channels.extend((self.close_peer, module_peer))
            self.close_peer.setblocking(False)
            module_peer.setblocking(False)
            inherited = (module_peer.fileno(),)
            compositor_env["WBG_NATIVE_CLOSE_FD"] = str(module_peer.fileno())
            command.append("--modules=/app/close-module.so")
        elif self.case in INPUT_CASES:
            self.input_peer, module_peer = socket.socketpair(type=socket.SOCK_SEQPACKET)
            self.close_channels.extend((self.input_peer, module_peer))
            self.input_peer.setblocking(False)
            module_peer.setblocking(False)
            inherited = (module_peer.fileno(),)
            compositor_env["WBG_NATIVE_INPUT_FD"] = str(module_peer.fileno())
            if self.authentication is not None:
                compositor_env["WBG_NATIVE_INPUT_AUTH"] = "1"
            command.append("--modules=/app/input-module.so")
        compositor = self.spawn(command, user=True, environment=compositor_env, pass_fds=inherited)
        if module_peer is not None:
            module_peer.close()
        self.phase = "compositor"
        self.pump(lambda: Path("/run/wbg/wayland-0").exists()
                  or self.observation(compositor) is not None)
        socket_info = Path("/run/wbg/wayland-0").lstat()
        if not stat.S_ISSOCK(socket_info.st_mode) or socket_info.st_uid != self.uid:
            raise ValueError("owned compositor unavailable")
        observer_env = dict(env, WAYLAND_DISPLAY="/run/wbg/wayland-0")
        self.phase = "scope"
        scopes = self.capture(["/app/weston/bin/weston-debug", "--list"], observer_env, errors=True)
        if b"scene-graph" not in scopes:
            raise ValueError("scene scope unavailable")
        self.phase = "control"
        control = self.spawn(["/app/weston/bin/weston-simple-shm"], user=True,
                             environment=observer_env)
        control_deadline = min(self.deadline, time.monotonic() + 4)
        control_seen = False
        control_scene = b""
        for _ in range(8):
            control_scene = self.capture(["/app/weston/bin/weston-debug", "scene-graph"],
                                         observer_env, deadline=control_deadline)
            if self.observation(control) is not None:
                raise ValueError("positive control exited early")
            if _scene_has_view(control_scene, control.pid, b"simple-shm"):
                control_seen = True
                break
            pause = time.monotonic() + .1
            self.pump(lambda: time.monotonic() >= pause, .2, deadline=control_deadline)
        if not control_seen:
            self.phase = "control-no-title" if b"simple-shm" not in control_scene else "control-no-pid"
            raise ValueError("positive scene control unavailable")
        if self.case in CLOSE_CASES:
            self.phase = "close-control"
            if self.request_window_close(control.pid) != b"R":
                raise ValueError("wrong-title close was not refused")
            scene = self.capture(["/app/weston/bin/weston-debug", "scene-graph"],
                                 observer_env, deadline=control_deadline)
            if self.observation(control) is not None or not _scene_has_view(scene, control.pid, b"simple-shm"):
                raise ValueError("wrong-title control did not remain live and mapped")
        elif self.case in INPUT_CASES:
            self.phase = "input-control"
            if self.request_input(control.pid, 3) != b"R":
                raise ValueError("wrong-title input was not refused")
            scene = self.capture(["/app/weston/bin/weston-debug", "scene-graph"],
                                 observer_env, deadline=control_deadline)
            if self.observation(control) is not None or not _scene_has_view(scene, control.pid, b"simple-shm"):
                raise ValueError("wrong-title input control changed")
        self.phase = "control-stop"
        control.send_signal(signal.SIGINT)
        self.pump(lambda: self.observation(control) is not None)
        control_outcome = self.observation(control)
        if control_outcome.si_code != os.CLD_EXITED or control_outcome.si_status != 0:
            raise ValueError("positive control did not retire")
        self.prepare_configuration()
        self.phase = "launch"
        arguments = self.launch_arguments()
        self.phase = "launch"
        parent_env = {"PATH": "/usr/bin"}
        if self.authentication is not None:
            parent_env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/run/wbg/custody/bus"
        if self.case not in AUTH_CASES:
            # Poll the anonymous capture's size; the entire private filesystem
            # also has a fixed cap. A process-wide RLIMIT_FSIZE would incorrectly
            # restrict the launcher's sealed executable memfd staging.
            self.parent_output = tempfile.TemporaryFile()
            self.parent = self.spawn(
                arguments,
                user=True, environment=parent_env, output=self.parent_output,
                capture_errors=True)
        else:
            self.parent = self.spawn(arguments, user=True, environment=parent_env)
        self.pump(lambda: self.client_pid is not None or self.observation(self.parent) is not None, 10)
        if self.client_pid is None or len(self.pipes) != 1:
            self.phase = "launch-parent-exited" if self.observation(self.parent) is not None else "launch-no-child"
            raise ValueError("normal parent did not bind its child")
        self.phase = "scene"
        accounting_started = time.monotonic()
        accounting = self.main_thread_observation() if self.case == "inspect" else None
        seen = False
        scene_deadline = min(self.deadline, time.monotonic() + 8)
        # The full ceremony needs later prompt observers under the same fixed
        # child cap. Sample less frequently, without renewing its scene budget.
        for _ in range(16 if self.authentication is not None else 32):
            if time.monotonic() >= scene_deadline:
                break
            scene = self.capture(["/app/weston/bin/weston-debug", "scene-graph"], observer_env,
                                 deadline=scene_deadline)
            if self.observation(self.parent) is not None:
                self.phase = "scene-parent-exited"
                raise ValueError("parent exited before scene witness")
            if select.select([self.client_fd], [], [], 0)[0]:
                self.phase = "scene-child-exited"
                raise ValueError("child exited before scene witness")
            # Only an exact child's public toplevel view is recorded. This is
            # not encrypted Accepted, physical-pixel or fresh-human evidence.
            seen = _scene_has_view(scene, self.client_pid, TITLE)
            if seen:
                break
            pause = min(scene_deadline, time.monotonic() + (.4 if self.authentication is not None else .2))
            self.pump(lambda: time.monotonic() >= pause, .5 if self.authentication is not None else .3,
                      deadline=scene_deadline)
        if not seen:
            if not scene:
                self.phase = "scene-empty"
            elif b"Weston scene graph at " not in scene:
                self.phase = "scene-no-header"
            elif b"View " not in scene:
                self.phase = "scene-no-view"
            elif TITLE in scene:
                self.phase = "scene-title-only"
            elif f"PID {self.client_pid},".encode("ascii") in scene:
                self.phase = "scene-pid-only"
            elif b"Wobbegong" in scene:
                self.phase = "scene-title-truncated"
            elif b"xdg_toplevel" not in scene:
                self.phase = "scene-no-toplevel"
                if accounting is not None:
                    final_ticks, waiting = self.main_thread_observation()
                    elapsed = time.monotonic() - accounting_started
                    busy = (final_ticks - accounting[0]) / os.sysconf("SC_CLK_TCK") > .7 * elapsed
                    self.phase += "-busy" if busy else "-futex" if waiting == "futex" else "-waiting"
            raise ValueError("exact public scene view not observed")
        if self.case in AUTH_CASES:
            children = Path(f"/proc/{self.parent.pid}/task/{self.parent.pid}/children").read_text(encoding="ascii")
            if children.split() != [str(self.client_pid)]:
                raise ValueError("unexpected authentication child")
        if self.authentication is not None:
            self.authentication.ceremony(observer_env)
        elif self.case in CLOSE_CASES:
            # A fixed settling interval exercises ordinary idle close. This is
            # not a readiness assertion; only the checked parent zero exit below
            # can establish completed encrypted startup/Detach/drain/joins.
            self.phase = "close-request"
            pause = time.monotonic() + .5
            self.pump(lambda: time.monotonic() >= pause, 1)
            self.pin_client(self.client_pid)
            if self.request_window_close(self.client_pid) != b"C":
                raise ValueError("exact compositor close was not sent")
        elif self.case in INPUT_CASES:
            self.phase = "input-request"
            pause = time.monotonic() + .5
            self.pump(lambda: time.monotonic() >= pause, 1)
            self.pin_client(self.client_pid)
            if self.request_input(self.parent.pid, 3) != b"R":
                raise ValueError("wrong-process input was not refused")
            # GTK's initial focus is the first ordinary control. Backtab then
            # Space closes through normal widget input, without close protocol,
            # a client test hook, an application signal or a synthetic permit.
            if (self.request_input(self.client_pid, 2) != b"K"
                    or self.request_input(self.client_pid, 3) != b"K"):
                raise ValueError("exact input was not delivered")
        elif self.case == "source-lock":
            self.locked = True
            session.Lock()
        else:
            self.parent.send_signal(signal.SIGTERM)
        self.phase = "stop"
        self.pump(lambda: self.observation(self.parent) is not None, 8)
        outcome = self.observation(self.parent)
        expected_status = 0 if self.case in CLOSE_CASES + INPUT_CASES else 1
        if outcome.si_code != os.CLD_EXITED or outcome.si_status != expected_status:
            raise ValueError("parent completion differs")
        self.pump(lambda: bool(select.select([self.client_fd], [], [], 0)[0]))
        # A pidfd exit does not itself prove reaping; the exited parent has
        # relinquished the exact child. Namespace init must not inherit it.
        try:
            os.waitid(os.P_PID, self.client_pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            pass
        else:
            raise ValueError("normal parent left an adopted child")
        for peer in self.pipes:
            if peer.recv(1) != b"":
                raise ValueError("inhibitor still retained")
        if self.parent_output is not None:
            self.parent_output.seek(0)
            _parent_feedback(self.parent_output.read(MAX_CAPTURE + 1), expected_status == 0)
        if self.authentication is not None:
            self.authentication.finish()
        elif self.case in AUTH_CASES:
            if (self.counter_probe is None or select.select([self.counter_probe], [], [], 0)[0]
                    or Path("/run/wbg/profile.db").read_bytes() != AUTH_PROFILE
                    or any(Path("/run/wbg/profile.db" + suffix).exists()
                           for suffix in (".lock", "-wal", "-shm", "-journal"))):
                raise ValueError("unexpected authentication or repository work")
        elif Path("/run/wbg/profile.db").exists():
            raise ValueError("unexpected repository operation")
        if self.case in INPUT_CASES:
            self.retire_input(compositor)
        self.phase = "complete"
        # Keep service objects alive through all cleanup observations.
        assert manager is not None and session is not None


if __name__ == "__main__":
    owner = None
    passed = False
    try:
        if len(sys.argv) != 5 or sys.argv[4] not in ("inspect", "source-lock", "parent-term", "window-close", "authenticated-window-close",
                                                   "keyboard-close", "authenticated-keyboard-close", "authenticated-unlock-lock"):
            raise ValueError("entry refused")
        owner = OwnedCase(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4])
        owner.run()
        passed = True
    except Exception:
        print("WBG_NATIVE_PARENT phase " + (owner.phase if owner else "entry"), flush=True)
    finally:
        if owner is not None and not owner.cleanup():
            passed = False
    if passed:
        print(f"WBG_NATIVE_PARENT {owner.case} passed", flush=True)
    raise SystemExit(0 if passed else 1)
