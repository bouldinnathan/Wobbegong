#!/usr/bin/env python3
"""Memory-only encrypted Secret Service test double; NEVER a product keyring.

Uses the exact oo7 0.5 encrypted-session test profile: RFC2409 group 2 DH,
128-byte padded shared secret, HKDF-SHA256(empty info/salt), AES-128-CBC/PKCS7.
This exercises real D-Bus and client crypto, NOT native OS secure storage,
at-rest security, authentication of a hostile same-UID service, or crypto review.
All state is volatile; Python secret memory is not claimed zeroized.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SERVICE = "org.freedesktop.Secret.Service"
COLLECTION = "org.freedesktop.Secret.Collection"
ITEM = "org.freedesktop.Secret.Item"
PROPERTIES = "org.freedesktop.DBus.Properties"
FIXTURE = "org.wobbegong.TestSecretService"
BASE = "/org/freedesktop/secrets"
COLL = BASE + "/collection/default"
PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDE"
    "E386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16
)


class Refused(dbus.DBusException):
    _dbus_error_name = "org.freedesktop.DBus.Error.Failed"


class CapacityObservations:
    """Fixed diagnostic facts only, never secret metadata or success authority.

    Absence does not prove a limit was never reached: a diagnostic write can
    fail. Record at most one attempt per kind without replacing an existing
    file or changing the original Secret Service refusal on filesystem errors.
    """

    RECORDS = {
        "ITEMS": ("fixture-capacity-items.ready", b"fixture-capacity-items-v1\n"),
        "SESSIONS": ("fixture-capacity-sessions.ready", b"fixture-capacity-sessions-v1\n"),
        "PENDING": ("fixture-capacity-pending.ready", b"fixture-capacity-pending-v1\n"),
    }

    def __init__(self, root: Path):
        metadata = root.lstat()
        if (not root.is_absolute() or root.resolve() != root
                or not self._private_directory(metadata)):
            raise ValueError("invalid capacity observation root")
        self.root = root
        self._identity = (metadata.st_dev, metadata.st_ino)
        self._attempted: set[str] = set()

    @staticmethod
    def _private_directory(metadata) -> bool:
        return (stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.getuid()
                and stat.S_IMODE(metadata.st_mode) == 0o700)

    def observe(self, kind: str) -> None:
        if type(kind) is not str or kind not in self.RECORDS:
            raise ValueError("invalid capacity observation kind")
        if kind in self._attempted:
            return
        self._attempted.add(kind)
        name, payload = self.RECORDS[kind]
        try:
            directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                metadata = os.fstat(directory)
                if (not self._private_directory(metadata)
                        or (metadata.st_dev, metadata.st_ino) != self._identity):
                    return
                descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                     | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
            finally:
                os.close(directory)
        except OSError:
            # A failed optional observation cannot replace the tested refusal.
            return


def session_material(peer: bytes, private: int) -> tuple[bytes, bytes]:
    if not 1 < private < PRIME - 1 or not 1 <= len(peer) <= 128 or not 1 < int.from_bytes(peer, "big") < PRIME - 1:
        raise Refused("fixture refused")
    shared = pow(int.from_bytes(peer, "big"), private, PRIME).to_bytes(128, "big")
    key = HKDF(algorithm=hashes.SHA256(), length=16, salt=None, info=b"").derive(shared)
    return pow(2, private, PRIME).to_bytes(128, "big"), key


def seal(key: bytes, plain: bytes) -> tuple[bytes, bytes]:
    if len(plain) > 4096:
        raise Refused("fixture bound")
    iv = os.urandom(16)
    pad = padding.PKCS7(128).padder()
    data = pad.update(plain) + pad.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv, cipher.update(data) + cipher.finalize()


def open_secret(key: bytes, iv: bytes, sealed: bytes) -> bytes:
    if len(iv) != 16 or not sealed or len(sealed) > 4112 or len(sealed) % 16:
        raise Refused("fixture bound")
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    pad = padding.PKCS7(128).unpadder()
    return pad.update(cipher.update(sealed) + cipher.finalize()) + pad.finalize()


class CrashBarrier:
    """Fixed test-call sequences only; no content, path, process or command API.

    The paused D-Bus reply cannot be released into a live caller. Reset requires
    its unique connection's observed disappearance; retained callbacks are then
    discarded. This is private-bus coordination, not same-UID authentication.
    """

    _CREATE = ("create-before", "create-after")
    _WRITE = ("write-before", "write-after")
    SEQUENCES = {
        "create-stored": _CREATE,
        "create-ready-before": _CREATE + _WRITE[:1],
        "create-ready-after": _CREATE + _WRITE,
        "create-commit-before": _CREATE + _WRITE + _WRITE[:1],
        "create-commit-after": _CREATE + _WRITE + _WRITE,
        "resume-commit-before": _WRITE[:1],
        "resume-commit-after": _WRITE,
    }

    def __init__(self):
        self.generation = 0
        self.sequence = ()
        self.position = 0
        self.pending = None
        self.gone = False

    @property
    def active(self):
        return bool(self.sequence)

    def arm(self, case):
        if self.active or case not in self.SEQUENCES or self.generation >= 32:
            raise Refused("fixture barrier refused")
        self.generation += 1
        self.sequence = self.SEQUENCES[case]
        self.position, self.pending, self.gone = 0, None, False
        return self.generation

    def step(self, event, sender, failure):
        if not self.active:
            return False
        if (self.pending is not None or self.position >= len(self.sequence)
                or self.sequence[self.position] != event or not sender):
            raise Refused("fixture barrier refused")
        self.position += 1
        if self.position != len(self.sequence):
            return False
        self.pending = (sender, failure)
        return True

    def disconnected(self, name):
        if self.pending is not None and self.pending[0] == name:
            self.gone = True

    def state(self, generation):
        if not self.active or generation != self.generation:
            raise Refused("fixture barrier refused")
        return 3 if self.gone else 2 if self.pending is not None else 1

    def reset(self, generation):
        self.state(generation)
        if self.pending is not None and not self.gone:
            raise Refused("fixture barrier refused")
        self.sequence, self.pending = (), None
        self.position, self.gone = 0, False


class LateWrite:
    """One accepted write may complete after its original connection disappears.

    Fixed private-fixture control only. No caller supplies content, an item or
    a replacement result. Retain at most one bounded write and no live reply.
    """

    def __init__(self):
        self.generation = 0
        self.phase = 0
        self.pending = None

    @property
    def active(self):
        return self.phase in (1, 2, 3)

    def arm(self):
        if self.active or self.generation >= 32:
            raise Refused("fixture late write refused")
        self.generation += 1
        self.phase = 1
        return self.generation

    def capture(self, item, plain, sender, failure):
        if self.phase != 1:
            return False
        if not sender or len(plain) > 4096:
            raise Refused("fixture late write refused")
        self.pending = (item, plain, str(sender), failure)
        self.phase = 2
        return True

    def disconnected(self, name):
        if self.phase == 2 and self.pending[2] == name:
            self.phase = 3

    def state(self, generation):
        if not self.phase or generation != self.generation:
            raise Refused("fixture late write refused")
        return self.phase

    def release(self, generation):
        if self.state(generation) != 3:
            raise Refused("fixture late write refused")
        item, plain, _sender, _failure = self.pending
        if item.service.items.get(item.path) is not item:
            raise Refused("fixture late write refused")
        # The service already accepted/decrypted this write. Client loss does
        # not withdraw the effect. The abandoned reply is deliberately discarded.
        item.content = plain
        self.pending = None
        self.phase = 4


class Session(dbus.service.Object):
    def __init__(self, service, path, owner, key):
        super().__init__(service.bus, path)
        self.service, self.path, self.owner, self.key = service, path, owner, key

    @dbus.service.method("org.freedesktop.Secret.Session", in_signature="", out_signature="", sender_keyword="sender")
    def Close(self, sender=None):
        if sender != self.owner:
            raise Refused("fixture refused")
        self.service.sessions.pop(self.path, None)
        self.remove_from_connection()


class StoredItem(dbus.service.Object):
    def __init__(self, service, path, attrs, content):
        super().__init__(service.bus, path)
        self.service, self.path, self.attrs, self.content = service, path, dict(attrs), content

    @dbus.service.method(PROPERTIES, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        if interface != ITEM:
            raise Refused("fixture refused")
        return {"Locked": dbus.Boolean(self.service.mode == "locked"),
                "Attributes": dbus.Dictionary(self.attrs, signature="ss"),
                "Label": "test item", "Created": dbus.UInt64(0), "Modified": dbus.UInt64(0)}[str(prop)]

    @dbus.service.method(PROPERTIES, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        return {key: self.Get(interface, key) for key in ("Locked", "Attributes", "Label", "Created", "Modified")}

    @dbus.service.method(ITEM, in_signature="o", out_signature="(oayays)", sender_keyword="sender")
    def GetSecret(self, path, sender=None):
        key = self.service.key(path, sender)
        content = self.content
        if self.service.mode == "corrupt-read" and len(content) == 257:
            content = content[:161] + bytes([content[161] ^ 1]) + content[162:]
        iv, ciphertext = seal(key, content)
        return dbus.ObjectPath(path), dbus.ByteArray(iv), dbus.ByteArray(ciphertext), "application/octet-stream"

    @dbus.service.method(ITEM, in_signature="(oayays)", out_signature="", sender_keyword="sender", async_callbacks=("reply", "failure"))
    def SetSecret(self, secret, reply, failure, sender=None):
        plain = self.service.decrypt(secret, sender)
        if self.service.late_write.capture(self, plain, sender, failure):
            return
        if self.service.mode == "pause-write":
            if len(self.service.pending) >= 32:
                self.service.observe_capacity("PENDING")
                raise Refused("fixture bound")
            self.service.pending.append(failure)
            return
        if self.service.mode == "fail-before-write":
            raise Refused("fixture injected refusal")
        if self.service.barrier.step("write-before", sender, failure):
            return
        self.content = plain
        if self.service.barrier.step("write-after", sender, failure):
            return
        if self.service.mode == "fail-after-write":
            raise Refused("fixture injected ambiguity")
        reply()

    @dbus.service.method(ITEM, in_signature="", out_signature="o")
    def Delete(self):
        self.service.items.pop(self.path)
        self.remove_from_connection()
        return dbus.ObjectPath("/")


class Collection(dbus.service.Object):
    def __init__(self, service):
        super().__init__(service.bus, COLL)
        self.service = service

    @dbus.service.method(PROPERTIES, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        if interface != COLLECTION:
            raise Refused("fixture refused")
        return {"Locked": dbus.Boolean(self.service.mode == "locked"),
                "Items": dbus.Array(self.service.items, signature="o"),
                "Label": "test collection", "Created": dbus.UInt64(0), "Modified": dbus.UInt64(0)}[str(prop)]

    @dbus.service.method(PROPERTIES, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        return {key: self.Get(interface, key) for key in ("Locked", "Items", "Label", "Created", "Modified")}

    @dbus.service.method(COLLECTION, in_signature="a{ss}", out_signature="ao")
    def SearchItems(self, attrs):
        if self.service.mode == "missing":
            return []
        result = [path for path, item in self.service.items.items() if all(item.attrs.get(key) == value for key, value in attrs.items())]
        return result * 2 if self.service.mode == "duplicate" else result

    @dbus.service.method(COLLECTION, in_signature="a{sv}(oayays)b", out_signature="oo", sender_keyword="sender", async_callbacks=("reply", "failure"))
    def CreateItem(self, props, secret, replace, reply, failure, sender=None):
        if replace:
            raise Refused("fixture bound")
        if len(self.service.items) >= 512:
            self.service.observe_capacity("ITEMS")
            raise Refused("fixture bound")
        plain = self.service.decrypt(secret, sender)
        attrs = props[ITEM + ".Attributes"]
        if len(attrs) > 8 or any(len(str(value)) > 256 for value in attrs.values()):
            raise Refused("fixture bound")
        if self.service.barrier.step("create-before", sender, failure):
            return
        self.service.counter += 1
        path = COLL + "/item" + str(self.service.counter)
        self.service.items[path] = StoredItem(self.service, path, attrs, plain)
        if self.service.barrier.step("create-after", sender, failure):
            return
        reply(dbus.ObjectPath(path), dbus.ObjectPath("/"))


class Service(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, BASE)
        self.bus, self.sessions, self.items = bus, {}, {}
        self.counter, self.mode = 0, "normal"
        self.pending = []
        self.barrier = CrashBarrier()
        self.late_write = LateWrite()
        self.generations = []
        self.capacity_observations = None
        self.collection = Collection(self)
        bus.add_signal_receiver(self.disconnected, signal_name="NameOwnerChanged", dbus_interface="org.freedesktop.DBus")

    def observe_capacity(self, kind):
        if self.capacity_observations is not None:
            self.capacity_observations.observe(kind)

    def disconnected(self, name, old, new):
        if not new:
            self.barrier.disconnected(name)
            self.late_write.disconnected(name)
            for path, session in list(self.sessions.items()):
                if session.owner == name:
                    self.sessions.pop(path, None)
                    session.remove_from_connection()

    def key(self, path, sender):
        session = self.sessions.get(str(path))
        if self.mode in ("locked", "unavailable") or session is None or session.owner != sender:
            raise Refused("fixture refused")
        return session.key

    def decrypt(self, secret, sender):
        path, iv, value, _content_type = secret
        return open_secret(self.key(path, sender), bytes(iv), bytes(value))

    @dbus.service.method(SERVICE, in_signature="sv", out_signature="vo", sender_keyword="sender")
    def OpenSession(self, algorithm, peer, sender=None):
        if algorithm != "dh-ietf1024-sha256-aes128-cbc-pkcs7" or self.mode == "unavailable":
            raise Refused("fixture refused")
        if len(self.sessions) >= 2048:
            self.observe_capacity("SESSIONS")
            raise Refused("fixture refused")
        public, key = session_material(bytes(peer), int.from_bytes(os.urandom(32), "big"))
        self.counter += 1
        path = BASE + "/session/s" + str(self.counter)
        self.sessions[path] = Session(self, path, sender, key)
        return dbus.ByteArray(public, variant_level=1), dbus.ObjectPath(path)

    @dbus.service.method(SERVICE, in_signature="s", out_signature="o")
    def ReadAlias(self, alias):
        return dbus.ObjectPath(COLL if alias == "default" else "/")

    @dbus.service.method(FIXTURE, in_signature="s", out_signature="")
    def SetMode(self, mode):
        if self.barrier.active or self.late_write.active or mode not in ("normal", "locked", "unavailable", "fail-before-write", "fail-after-write", "pause-write", "missing", "duplicate", "corrupt-read"):
            raise Refused("fixture refused")
        self.mode = str(mode)
        if mode == "normal":
            pending, self.pending = self.pending, []
            for failure in pending:
                failure(Refused("fixture cancelled write"))

    @dbus.service.method(FIXTURE, in_signature="", out_signature="u")
    def PendingWrites(self):
        return dbus.UInt32(len(self.pending))

    @dbus.service.method(FIXTURE, in_signature="", out_signature="u")
    def ArmLateWrite(self):
        if self.mode != "normal" or self.pending or self.barrier.active:
            raise Refused("fixture late write refused")
        return dbus.UInt32(self.late_write.arm())

    @dbus.service.method(FIXTURE, in_signature="u", out_signature="u")
    def LateWriteState(self, generation):
        return dbus.UInt32(self.late_write.state(int(generation)))

    @dbus.service.method(FIXTURE, in_signature="u", out_signature="")
    def ReleaseLateWrite(self, generation):
        self.late_write.release(int(generation))

    @dbus.service.method(FIXTURE, in_signature="s", out_signature="u")
    def ArmCrashBarrier(self, case):
        if self.mode != "normal" or self.pending or self.late_write.active:
            raise Refused("fixture barrier refused")
        return dbus.UInt32(self.barrier.arm(str(case)))

    @dbus.service.method(FIXTURE, in_signature="u", out_signature="u")
    def CrashBarrierState(self, generation):
        return dbus.UInt32(self.barrier.state(int(generation)))

    @dbus.service.method(FIXTURE, in_signature="u", out_signature="")
    def ResetCrashBarrier(self, generation):
        self.barrier.reset(int(generation))

    @dbus.service.method(FIXTURE, in_signature="", out_signature="")
    def RotateOwner(self):
        """Test-only new bus owner with identical volatile item contents.

        This is not a restart of GNOME Keyring or an OS suspend simulation.
        Existing sessions remain on the old connection; fresh sessions must
        use the new owner. Only the current owner may rotate, at most 3 times.
        """
        if (self.mode != "normal" or self.pending or self.barrier.active or self.late_write.active or not self.generations
                or self.generations[-1][1] is not self or len(self.generations) >= 4):
            raise Refused("fixture refused")
        replacement_bus = dbus.bus.BusConnection(os.environ["DBUS_SESSION_BUS_ADDRESS"])
        replacement = Service(replacement_bus)
        replacement.capacity_observations = self.capacity_observations
        replacement.counter = self.counter
        for path, item in self.items.items():
            replacement.items[path] = StoredItem(replacement, path, item.attrs, item.content)
        if self.bus.release_name("org.freedesktop.secrets") != dbus.bus.RELEASE_NAME_REPLY_RELEASED:
            replacement_bus.close()
            raise Refused("fixture refused")
        name = dbus.service.BusName("org.freedesktop.secrets", bus=replacement_bus,
                                   do_not_queue=True, allow_replacement=False, replace_existing=False)
        replacement.generations = self.generations
        self.generations.append((name, replacement))


def main() -> int:
    # Only the runner's private bus and exact private XDG layout may host this
    # intentionally unauthenticated test double. Never activate on an ambient bus.
    from run_native_custody_tests import _validate_child_paths
    if len(sys.argv) != 2 or os.environ.get("WOBBEGONG_NATIVE_CUSTODY_FIXTURE") != "1":
        return 2
    root = Path(sys.argv[1])
    if not _validate_child_paths(root, root / "tests", root / "runtime", root / "private-marker"):
        return 2
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    name = dbus.service.BusName("org.freedesktop.secrets", bus=bus, do_not_queue=True, allow_replacement=False, replace_existing=False)
    service = Service(bus)
    service.capacity_observations = CapacityObservations(root / "tests")
    service.generations.append((name, service))
    GLib.MainLoop().run()
    del service, name
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
