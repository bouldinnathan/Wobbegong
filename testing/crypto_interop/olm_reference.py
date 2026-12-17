"""Isolated deprecated-libolm test reference. Never import into a product.

Only synthetic peers and public deterministic reference randomness. The parent
runner owns time/process-group supervision. No network, store or key-file API.
"""
from __future__ import annotations

import base64
import ctypes as ct
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_NATIVE = 65_411
MAX_FRAME = 65_423
MAX_LINE = 140_000
MAX_BUFFER = 128 * 1024
PICKLE_KEY = b'wobbegong-public-olm-fixture-key-v1'
SIZES = (1, 257, 8192)

class Refused(Exception):
    pass

class CryptoRejected(Exception):
    pass

def require(value: bool) -> None:
    if not value:
        raise Refused()

def unhex(value: bytes, maximum: int) -> bytes:
    require(0 < len(value) <= maximum * 2 and len(value) % 2 == 0
            and re.fullmatch(b'[0-9a-f]+', value) is not None)
    return bytes.fromhex(value.decode('ascii'))

def unbase64(value: bytes, maximum: int) -> bytes:
    require(0 < len(value) <= ((maximum+2)//3)*4 and b'=' not in value)
    try:
        decoded = base64.b64decode(value + b'=' * (-len(value) % 4), validate=True)
    except ValueError:
        raise Refused() from None
    require(len(decoded) <= maximum and base64.b64encode(decoded).rstrip(b'=') == value)
    return decoded

def frame(kind: int, native: bytes) -> bytes:
    require(type(kind) is int and kind in (0, 1) and 0 < len(native) <= MAX_NATIVE)
    size = len(native)
    head = (bytes([0x40+size]) if size < 24 else bytes([0x58, size]) if size < 256
            else b'\x59' + size.to_bytes(2, 'big'))
    return b'\xa4\x00\x18\x18\x01\x02\x02' + bytes([kind, 3]) + head + native

def unframe(value: bytes) -> tuple[int, bytes]:
    require(11 <= len(value) <= MAX_FRAME and value[:7] == b'\xa4\x00\x18\x18\x01\x02\x02'
            and value[7] in (0, 1) and value[8] == 3)
    head = value[9]
    if 0x41 <= head <= 0x57:
        size, start = head-0x40, 10
    elif head == 0x58:
        require(len(value) >= 11 and value[10] >= 24)
        size, start = value[10], 11
    elif head == 0x59:
        require(len(value) >= 12)
        size, start = int.from_bytes(value[10:12], 'big'), 12
        require(size >= 256)
    else:
        raise Refused()
    require(0 < size <= MAX_NATIVE and len(value) == start+size)
    return value[7], value[start:]

def payload(index: int) -> bytes:
    require(type(index) is int and 0 <= index < len(SIZES))
    return bytes((i*73+index*17) % 256 for i in range(SIZES[index]))

def library_bytes(path: Path) -> bytes:
    require(path.is_absolute())
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 2*1024*1024)
        value = stream.read(2*1024*1024+1)
        after = os.fstat(stream.fileno())
    require(value.startswith(b'\x7fELF\x02\x01') and len(value) == before.st_size
            and (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_size, after.st_mtime_ns, after.st_ctime_ns))
    return value

class Object:
    def __init__(self, lib: 'Lib', kind: str):
        self.lib, self.kind = lib, kind
        self.memory = lib.buffer(lib.fn['olm_'+kind+'_size']())
        self.pointer = lib.fn['olm_'+kind](self.memory)
        require(bool(self.pointer))

    def close(self):
        if self.pointer:
            pointer = self.pointer
            self.pointer = None
            try:
                self.lib.ok(self.lib.fn['olm_clear_'+self.kind](pointer))
            finally:
                ct.memset(ct.addressof(self.memory), 0, ct.sizeof(self.memory))

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()

class Lib:
    def __init__(self, path: Path, digest: str):
        require(re.fullmatch('[0-9a-f]{64}', digest) is not None)
        require(hashlib.sha256(library_bytes(path)).hexdigest() == digest)
        self.library = ct.CDLL(str(path))  # Explicit caller-trusted staged fixture library.
        self.fn = {}
        size, ptr = ct.c_size_t, ct.c_void_p
        def bind(name, arguments, result=size):
            function = getattr(self.library, name)
            function.argtypes, function.restype = arguments, result
            self.fn[name] = function
        bind('olm_get_library_version', [ct.POINTER(ct.c_uint8)]*3, None)
        major, minor, patch = ct.c_uint8(), ct.c_uint8(), ct.c_uint8()
        self.fn['olm_get_library_version'](ct.byref(major), ct.byref(minor), ct.byref(patch))
        require((major.value, minor.value, patch.value) == (3, 2, 16))
        bind('olm_error', [])
        self.error = self.fn['olm_error']()
        require(self.error == ct.c_size_t(-1).value)
        for kind in ('account', 'session'):
            bind('olm_'+kind+'_size', [])
            bind('olm_'+kind, [ptr], ptr)
            bind('olm_clear_'+kind, [ptr])
            bind('olm_pickle_'+kind+'_length', [ptr])
            bind('olm_pickle_'+kind, [ptr, ptr, size, ptr, size])
            bind('olm_unpickle_'+kind, [ptr, ptr, size, ptr, size])
        bind('olm_session_last_error_code', [ptr], ct.c_int)
        bind('olm_create_account_random_length', [ptr])
        bind('olm_create_account', [ptr, ptr, size])
        bind('olm_account_generate_one_time_keys_random_length', [ptr, size])
        bind('olm_account_generate_one_time_keys', [ptr, size, ptr, size])
        for name in ('olm_account_identity_keys', 'olm_account_one_time_keys', 'olm_session_id'):
            bind(name+'_length', [ptr])
            bind(name, [ptr, ptr, size])
        bind('olm_create_inbound_session_from', [ptr, ptr, ptr, size, ptr, size])
        bind('olm_create_outbound_session_random_length', [ptr])
        bind('olm_create_outbound_session', [ptr, ptr, ptr, size, ptr, size, ptr, size])
        bind('olm_remove_one_time_keys', [ptr, ptr])
        bind('olm_encrypt_message_type', [ptr])
        bind('olm_encrypt_random_length', [ptr])
        bind('olm_encrypt_message_length', [ptr, size])
        bind('olm_encrypt', [ptr, ptr, size, ptr, size, ptr, size])
        bind('olm_decrypt_max_plaintext_length', [ptr, size, ptr, size])
        bind('olm_decrypt', [ptr, size, ptr, size, ptr, size])
        self.random_counter = 0

    def buffer(self, size: int):
        require(type(size) is int and 0 <= size <= MAX_BUFFER)
        return ct.create_string_buffer(max(1, size))

    def random(self, size: int):
        result = self.buffer(size)
        # PUBLIC test randomness only. Never an RNG implementation for real keys.
        self.random_counter += 1
        result.raw = bytes((i+self.random_counter*37) % 256 for i in range(max(1, size)))
        return result

    def ok(self, result: int) -> int:
        require(result != self.error)
        return result

    def crypto(self, session: Object, result: int) -> int:
        if result == self.error:
            # Reject only actual wire/MAC/key failures, never allocation, ABI or
            # fixture errors masquerading as a successful negative control.
            require(self.fn['olm_session_last_error_code'](session.pointer) in (3, 4, 5, 6))
            raise CryptoRejected()
        return result

    def output(self, name: str, obj: Object) -> bytes:
        size = self.fn[name+'_length'](obj.pointer)
        out = self.buffer(size)
        written = self.ok(self.fn[name](obj.pointer, out, size))
        require(written == size)
        return out.raw[:written]

    def new_account(self) -> Object:
        account = Object(self, 'account')
        try:
            size = self.fn['olm_create_account_random_length'](account.pointer)
            self.ok(self.fn['olm_create_account'](account.pointer, self.random(size), size))
            size = self.fn['olm_account_generate_one_time_keys_random_length'](account.pointer, 1)
            self.ok(self.fn['olm_account_generate_one_time_keys'](account.pointer, 1, self.random(size), size))
            return account
        except BaseException:
            account.close()
            raise

    def clone(self, source: Object) -> Object:
        name = 'olm_pickle_'+source.kind
        size = self.fn[name+'_length'](source.pointer)
        saved = self.buffer(size)
        require(self.ok(self.fn[name](source.pointer, PICKLE_KEY, len(PICKLE_KEY), saved, size)) == size)
        target = Object(self, source.kind)
        try:
            self.ok(self.fn['olm_unpickle_'+source.kind](target.pointer, PICKLE_KEY, len(PICKLE_KEY), saved, size))
            return target
        except BaseException:
            target.close()
            raise

    def inbound(self, account: Object, sender: bytes, native: bytes) -> Object:
        require(len(sender) == 32)
        session = Object(self, 'session')
        key = base64.b64encode(sender).rstrip(b'=')
        message = base64.b64encode(native).rstrip(b'=')
        try:
            self.crypto(session, self.fn['olm_create_inbound_session_from'](session.pointer,
                account.pointer, key, len(key), ct.create_string_buffer(message), len(message)))
            return session
        except BaseException:
            session.close()
            raise

    def decrypt(self, session: Object, kind: int, native: bytes) -> bytes:
        message = base64.b64encode(native).rstrip(b'=')
        size = self.crypto(session, self.fn['olm_decrypt_max_plaintext_length'](
            session.pointer, kind, ct.create_string_buffer(message), len(message)))
        out = self.buffer(size)
        written = self.crypto(session, self.fn['olm_decrypt'](session.pointer, kind,
            ct.create_string_buffer(message), len(message), out, size))
        require(written <= size)
        return out.raw[:written]

    def encrypt(self, session: Object, index: int) -> bytes:
        plain = payload(index)
        kind = self.ok(self.fn['olm_encrypt_message_type'](session.pointer))
        random_size = self.fn['olm_encrypt_random_length'](session.pointer)
        size = self.fn['olm_encrypt_message_length'](session.pointer, len(plain))
        out = self.buffer(size)
        written = self.ok(self.fn['olm_encrypt'](session.pointer, plain, len(plain),
            self.random(random_size), random_size, out, size))
        require(written == size)
        return frame(kind, unbase64(out.raw[:written], MAX_NATIVE))

def serve(lib: Lib, incoming, outgoing) -> None:
    account, session = lib.new_account(), None
    replies, accepted, rejected, restored, total = 0, 0, 0, 0, 0
    def send(value: bytes):
        require(len(value) <= MAX_LINE and b'\n' not in value and b'\r' not in value)
        outgoing.write(value+b'\n')
        outgoing.flush()
    try:
        keys = json.loads(lib.output('olm_account_identity_keys', account))
        prekeys = json.loads(lib.output('olm_account_one_time_keys', account))
        require(set(keys) == {'curve25519', 'ed25519'} and set(prekeys) == {'curve25519'}
                and len(prekeys['curve25519']) == 1)
        public = [unbase64(value.encode('ascii'), 32) for value in
                  (keys['curve25519'], keys['ed25519'], next(iter(prekeys['curve25519'].values())))]
        require(all(len(value) == 32 for value in public))
        send(b'OLM-REFERENCE-V1 '+b' '.join(value.hex().encode('ascii') for value in public))
        for _ in range(128):
            line = incoming.readline(MAX_LINE+1)
            total += len(line)
            require(0 < len(line) <= MAX_LINE and total <= 4*1024*1024
                    and line.endswith(b'\n') and b'\r' not in line)
            fields = line[:-1].split(b' ')
            command = fields[0]
            if command == b'DONE':
                require(len(fields) == 1 and session is not None and replies == 3
                        and accepted > 0 and incoming.read(1) == b'')
                send(f'DONE {accepted} {rejected} {restored}'.encode('ascii'))
                return
            if command == b'OUTBOUND':
                require(len(fields) == 3 and session is None and accepted == 0)
                identity, prekey = [unhex(value, 32) for value in fields[1:]]
                require(len(identity) == len(prekey) == 32)
                session = Object(lib, 'session')
                random_size = lib.fn['olm_create_outbound_session_random_length'](session.pointer)
                identity, prekey = [base64.b64encode(value).rstrip(b'=') for value in (identity, prekey)]
                lib.ok(lib.fn['olm_create_outbound_session'](session.pointer, account.pointer,
                    identity, len(identity), prekey, len(prekey), lib.random(random_size), random_size))
                send(b'OUTBOUND')
            elif command in (b'ACCEPT', b'REJECT-FIRST'):
                require(len(fields) == 3 and session is None)
                sender, wire = unhex(fields[1], 32), unhex(fields[2], MAX_FRAME)
                kind, native = unframe(wire)
                require(kind == 0)
                with lib.clone(account) as copied:
                    try:
                        candidate = lib.inbound(copied, sender, native)
                        try:
                            plain = lib.decrypt(candidate, kind, native)
                            require(command == b'ACCEPT')
                            lib.ok(lib.fn['olm_remove_one_time_keys'](account.pointer, candidate.pointer))
                            session, candidate = candidate, None
                        finally:
                            if candidate is not None:
                                candidate.close()
                    except CryptoRejected:
                        require(command == b'REJECT-FIRST')
                        rejected += 1
                        send(b'REFUSED')
                        continue
                accepted += 1
                send(b'OPENED '+hashlib.sha256(plain).hexdigest().encode('ascii')+b' '
                     +str(len(plain)).encode('ascii')+b' '+lib.output('olm_session_id', session))
            elif command in (b'OPEN', b'REJECT'):
                require(len(fields) == 2 and session is not None)
                kind, native = unframe(unhex(fields[1], MAX_FRAME))
                candidate = lib.clone(session)
                try:
                    try:
                        plain = lib.decrypt(candidate, kind, native)
                    except CryptoRejected:
                        require(command == b'REJECT')
                        rejected += 1
                        send(b'REFUSED')
                        continue
                    require(command == b'OPEN')
                    session.close()
                    session, candidate = candidate, None
                    accepted += 1
                    send(b'OPENED '+hashlib.sha256(plain).hexdigest().encode('ascii')+b' '
                         +str(len(plain)).encode('ascii')+b' '+lib.output('olm_session_id', session))
                finally:
                    if candidate is not None:
                        candidate.close()
            elif command == b'REPLY':
                require(len(fields) == 2 and session is not None and replies < 3
                        and fields[1] == str(replies).encode('ascii'))
                send(b'FRAME '+lib.encrypt(session, replies).hex().encode('ascii'))
                replies += 1
            elif command == b'RESTORE':
                require(len(fields) == 1 and session is not None and restored < 4)
                identity = lib.output('olm_session_id', session)
                copied_account = lib.clone(account)
                try:
                    copied_session = lib.clone(session)
                except BaseException:
                    copied_account.close()
                    raise
                old_account, old_session = account, session
                account, session = copied_account, copied_session
                try:
                    old_account.close()
                finally:
                    old_session.close()
                require(lib.output('olm_session_id', session) == identity)
                restored += 1
                send(b'RESTORED')
            else:
                raise Refused()
        raise Refused()
    finally:
        try:
            account.close()
        finally:
            if session is not None:
                session.close()

def main() -> int:
    try:
        require(sys.platform == 'linux' and sys.argv[1:] == ['--serve'])
        lib = Lib(Path(os.environ.get('WOBBEGONG_OLM_REFERENCE_LIBRARY', '')),
                  os.environ.get('WOBBEGONG_OLM_REFERENCE_SHA256', ''))
        serve(lib, sys.stdin.buffer, sys.stdout.buffer)
        return 0
    except (Refused, CryptoRejected, OSError, ValueError, KeyError, TypeError, AttributeError):
        # No traceback, foreign error string, key, pickle, message or path output.
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
