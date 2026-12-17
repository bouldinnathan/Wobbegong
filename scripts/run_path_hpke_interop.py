#!/usr/bin/env python3
"""Optional Linux-native OpenSSL/Rust fixture exchange; never enables production.

Local source/toolchain trust is required. No install, network, arbitrary-key API,
user store or caller-selected command. Public fixtures stay in bounded pipes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
C_SOURCE = ROOT / 'testing/crypto_interop/path_hpke_openssl.c'
FIXTURE = ROOT / 'testing/crypto_interop/path_hpke.v1.txt'
MAX_OUTPUT = 1024 * 1024
MAX_FIXTURE = 140_000
MARKER = b'wobbegong-path-hpke-interop-v1:3:1021\n'
KAT = b'hpke-rfc9180-a1.1-v1:2\n'

class InteropRefused(Exception):
    def __init__(self):
        super().__init__('HPKE interoperability refused')

class BackendUnavailable(Exception):
    def __init__(self):
        super().__init__('native HPKE backend unavailable')

@dataclass(frozen=True)
class CommandResult:
    returncode: int
    output: bytes = field(repr=False)

def _require(value: bool) -> None:
    if not value:
        raise InteropRefused()

def _read_regular(path: Path, limit: int) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        _require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit)
        data = stream.read(limit+1)
        after = os.fstat(stream.fileno())
    _require(len(data) == before.st_size and before.st_size == after.st_size
             and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns)
    return data

def _environment() -> dict[str, str]:
    env = {name: os.environ[name] for name in
           ('PATH', 'HOME', 'CARGO_HOME', 'RUSTUP_HOME', 'CARGO_TARGET_DIR')
           if name in os.environ}
    env.update({'LANG': 'C', 'LC_ALL': 'C', 'CARGO_TERM_COLOR': 'never',
                'CARGO_NET_OFFLINE': 'true', 'OPENSSL_CONF': '/dev/null'})
    return env

def _command(args: list[str], *, cwd: Path, env: dict[str, str], input: bytes = b'',
             timeout: float = 180, limit: int = MAX_OUTPUT) -> CommandResult:
    _require(0 < timeout <= 600 and 0 < limit <= MAX_OUTPUT and len(input) <= MAX_FIXTURE)
    _require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL)
    managed = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
    previous = {item: signal.getsignal(item) for item in managed}
    def interrupted(_number, _frame):
        raise InteropRefused()
    process = None
    output = bytearray()
    selector = selectors.DefaultSelector()
    code = None
    try:
        for item in managed:
            signal.signal(item, interrupted)
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, managed)
        try:
            process = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, close_fds=True,
                start_new_session=True,
                preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_SETMASK, old_mask))
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
        os.set_blocking(process.stdout.fileno(), False)
        selector.register(process.stdout, selectors.EVENT_READ)
        sent = 0
        if input:
            os.set_blocking(process.stdin.fileno(), False)
            selector.register(process.stdin, selectors.EVENT_WRITE)
        else:
            process.stdin.close()
        deadline = time.monotonic()+timeout
        eof = False
        while True:
            _require(time.monotonic() < deadline)
            terminal = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if terminal is not None and eof:
                break
            for item, event in selector.select(min(0.1, max(0, deadline-time.monotonic()))):
                if event & selectors.EVENT_READ:
                    chunk = os.read(item.fd, min(65536, limit-len(output)+1))
                    if chunk:
                        output.extend(chunk)
                        _require(len(output) <= limit)
                    else:
                        selector.unregister(process.stdout)
                        eof = True
                if event & selectors.EVENT_WRITE:
                    try:
                        sent += os.write(item.fd, input[sent:sent+4096])
                    except BrokenPipeError:
                        raise InteropRefused() from None
                    if sent == len(input):
                        selector.unregister(process.stdin)
                        process.stdin.close()
        _require(sent == len(input))
    finally:
        # Retain the unreaped leader until group cleanup to avoid signaling a
        # recycled process-group ID. Trusted children must not escape the group.
        for item in managed:
            signal.signal(item, signal.SIG_IGN)
        try:
            selector.close()
            if process is not None:
                try:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                finally:
                    try:
                        code = process.wait(timeout=10)
                    finally:
                        process.stdin.close()
                        process.stdout.close()
        finally:
            for item, handler in previous.items():
                signal.signal(item, handler)
    return CommandResult(code, bytes(output))

def _tools() -> tuple[str, str]:
    if sys.platform != 'linux' or not hasattr(os, 'WNOWAIT'):
        raise BackendUnavailable()
    resolved = [shutil.which(name) for name in ('cc', 'cargo')]
    if any(path is None for path in resolved):
        raise BackendUnavailable()
    return tuple(str(Path(path).resolve(strict=True)) for path in resolved)

def run() -> dict[str, object]:
    if sys.platform != 'linux':
        raise BackendUnavailable()
    source = _read_regular(C_SOURCE, 64*1024)
    fixture = _read_regular(FIXTURE, MAX_FIXTURE)
    _require(fixture.startswith(b'wobbegong-path-hpke-interop-v1\npublic-test-data-only\n')
             and fixture.count(b'\n') == 5 and b'\r' not in fixture)
    cc, cargo = _tools()
    env = _environment()
    with tempfile.TemporaryDirectory(prefix='wobbegong-hpke-interop.') as name:
        private = Path(name)
        staged = private / 'path_hpke_openssl.c'
        with staged.open('xb') as stream:
            stream.write(source)
        driver = private / 'path-hpke-openssl'
        built = _command([cc, '-std=c11', '-O2', '-Wall', '-Wextra', '-Wpedantic', '-Werror',
                          str(staged), '-o', str(driver), '-lcrypto'], cwd=private, env=env)
        if built.returncode != 0:
            # A missing/unsupported native API is not a passing skip.
            raise BackendUnavailable()
        driver.chmod(0o700)
        driver_hash = hashlib.sha256(_read_regular(driver, 8*1024*1024)).hexdigest()
        kat = _command([str(driver), 'known-answer'], cwd=private, env=env, limit=4096, timeout=30)
        _require(kat.returncode == 0 and kat.output == KAT)
        generated = _command([str(driver), 'vectors'], cwd=private, env=env, limit=MAX_FIXTURE, timeout=30)
        _require(generated.returncode == 0 and generated.output == fixture)
        env['WOBBEGONG_HPKE_INTEROP_DRIVER'] = str(driver)
        tested = _command([cargo, 'test', '--locked', '--offline', '-p', 'wobbegong-secure-endpoint',
            '--features', 'integration-evidence', '--lib', 'integration_evidence::hpke_interop::',
            '--', '--include-ignored', '--nocapture', '--test-threads=1'], cwd=ROOT, env=env, timeout=600)
        lines = tested.output.split(b'\n')
        summaries = [line for line in lines if line.startswith(b'test result:')]
        _require(tested.returncode == 0 and tested.output.count(MARKER) == 1
                 and lines.count(MARKER[:-1]) == 1 and len(summaries) == 1
                 and re.fullmatch(rb'test result: ok\. 4 passed; 0 failed; 0 ignored; '
                                  rb'0 measured; [0-9]+ filtered out; finished in [0-9]+\.[0-9]+s',
                                  summaries[0]) is not None)
        _require(_read_regular(C_SOURCE, 64*1024) == source and _read_regular(FIXTURE, MAX_FIXTURE) == fixture
                 and hashlib.sha256(_read_regular(driver, 8*1024*1024)).hexdigest() == driver_hash)
    return {'status': 'passed', 'rfc_encryption_sequences': 2, 'payload_cases': 3,
            'rust_tests': 4, 'negative_opens_per_implementation': 1021,
            'fixture_sha256': hashlib.sha256(fixture).hexdigest(),
            'source_sha256': hashlib.sha256(source).hexdigest(), 'driver_sha256': driver_hash,
            'production_enabled': False, 'qualified_review': False}

def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        _require(args in ([], ['--offline']))
        result = run()
    except BackendUnavailable:
        print(json.dumps({'status': 'BackendUnavailable', 'production_enabled': False}, sort_keys=True))
        return 3
    except (InteropRefused, OSError, ValueError, subprocess.SubprocessError):
        print(json.dumps({'status': 'InteropRefused', 'production_enabled': False}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
