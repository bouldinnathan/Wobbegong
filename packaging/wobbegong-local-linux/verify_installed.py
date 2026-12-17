#!/usr/bin/python3 -I
"""Exercise an installed private Wobbegong Local plaintext prototype."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath


PACKAGE_NAME = "wobbegong-local-prototype"
PACKAGE_VERSION = "0.1.0-1"
PYTHON_MODULES = (
    "__init__.py",
    "__main__.py",
    "demo.py",
    "headless.py",
    "models.py",
    "server.py",
    "store.py",
    "supervisor.py",
    "updater.py",
)
WEB_ASSETS = ("app.js", "demo-state.js", "index.html", "session.js", "styles.css")
READY_RE = re.compile(r"Wobbegong Local is ready at http://127[.]0[.]0[.]1:([0-9]{1,5})/\Z")
HEADLESS_RE = re.compile(r"Wobbegong Headless is ready at (http://127[.]0[.]0[.]1:[0-9]{1,5}/)\Z")
SESSION_RE = re.compile(r'\A"use strict";\nwindow[.]WOBBEGONG_SESSION = ("[^"\\]*(?:\\.[^"\\]*)*");\n\Z')


class VerificationError(RuntimeError):
    """An installed-boundary assertion failed."""


@dataclass(slots=True)
class _ManagedProcess:
    process: subprocess.Popen[bytes]
    buffered_output: bytearray = field(default_factory=bytearray)


def _parse_prefix(value: str) -> Path:
    if not value or "\x00" in value:
        raise argparse.ArgumentTypeError("prefix must be a nonempty absolute path")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise argparse.ArgumentTypeError("prefix must be canonical and absolute")
    resolved = path.resolve(strict=False)
    if resolved != path:
        raise argparse.ArgumentTypeError("prefix may not traverse a symlink or alias")
    return path


def _environment(root: Path) -> dict[str, str]:
    home = root / "home"
    state = root / "state"
    home.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    return {
        "HOME": os.fspath(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/nonexistent",
        "PYTHONHOME": "/nonexistent/wobbegong-hostile-home",
        "PYTHONPATH": "/nonexistent/wobbegong-hostile-path",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "XDG_STATE_HOME": os.fspath(state),
    }


def _run(command: list[str], *, environment: dict[str, str], timeout: float = 10.0) -> subprocess.CompletedProcess[bytes]:
    try:
        result = subprocess.run(
            command,
            cwd="/",
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise VerificationError("an installed command timed out") from error
    if result.returncode != 0:
        raise VerificationError(f"an installed command exited with status {result.returncode}")
    return result


def _readline(managed: _ManagedProcess, timeout: float = 10.0) -> str:
    process = managed.process
    if process.stdout is None:
        raise VerificationError("a child output pipe is unavailable")
    selector = selectors.DefaultSelector()
    try:
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        while b"\n" not in managed.buffered_output:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise VerificationError("an installed server did not become ready")
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                raise VerificationError("an installed server exited before readiness")
            managed.buffered_output.extend(chunk)
            if len(managed.buffered_output) > 16 * 1024:
                raise VerificationError("an installed server emitted oversized status output")
    finally:
        selector.close()
    line, _, remainder = managed.buffered_output.partition(b"\n")
    managed.buffered_output = bytearray(remainder)
    if len(line) > 4096:
        raise VerificationError("an installed server emitted an oversized status line")
    try:
        return line.rstrip(b"\r").decode("utf-8")
    except UnicodeDecodeError as error:
        raise VerificationError("an installed server emitted non-UTF-8 status output") from error


def _stop(managed: _ManagedProcess) -> None:
    process = managed.process
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=5)
    except ProcessLookupError:
        return
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def _start(command: list[str], environment: dict[str, str]) -> _ManagedProcess:
    return _ManagedProcess(
        subprocess.Popen(
            command,
            cwd="/",
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            start_new_session=True,
        )
    )


def _request(port: int, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        body = response.read(2 * 1024 * 1024 + 1)
        if len(body) > 2 * 1024 * 1024:
            raise VerificationError("an installed HTTP response exceeded its bound")
        response_headers = {name.lower(): value for name, value in response.getheaders()}
        return response.status, response_headers, body
    finally:
        connection.close()


def _assert_loopback_listener(port: int) -> None:
    proc = Path("/proc/net/tcp")
    if not proc.is_file():
        raise VerificationError("Linux socket-table evidence is unavailable")
    wanted = f"{port:04X}"
    matches: list[str] = []
    for line in proc.read_text(encoding="ascii").splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 4 and fields[1].endswith(f":{wanted}") and fields[3] == "0A":
            matches.append(fields[1].split(":", 1)[0])
    if matches != ["0100007F"]:
        raise VerificationError("the installed server listener is not exactly IPv4 loopback")
    proc6 = Path("/proc/net/tcp6")
    if proc6.is_file():
        for line in proc6.read_text(encoding="ascii").splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 4 and fields[1].endswith(f":{wanted}") and fields[3] == "0A":
                raise VerificationError("the installed server also has an IPv6 listener")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(128 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _expected_relative_files(*, portable: bool) -> set[str]:
    prefix = "" if portable else "usr/"
    library = f"{prefix}lib/{PACKAGE_NAME}"
    docs = f"{prefix}share/doc/{PACKAGE_NAME}"
    paths = {
        f"{prefix}bin/wobbegong-local",
        f"{prefix}bin/wobbegong-headless",
        f"{library}/wobbegong-local",
        f"{library}/wobbegong-headless",
        f"{docs}/README.md",
        f"{docs}/LICENSE_POLICY.md",
        f"{docs}/PACKAGE_STATUS.md",
    }
    paths.update(f"{library}/wobbegong_local/{name}" for name in PYTHON_MODULES)
    paths.update(f"{library}/web/{name}" for name in WEB_ASSETS)
    if portable:
        paths.add(".wobbegong-local-prototype-root")
    return paths


def _read_manifest(path: Path) -> dict[str, object]:
    metadata = os.lstat(path)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_size < 1
        or metadata.st_size > 1024 * 1024
    ):
        raise VerificationError("the installed payload manifest is not a bounded unique regular file")
    if stat.S_IMODE(metadata.st_mode) != 0o644:
        raise VerificationError("the installed payload manifest has an unexpected mode")
    try:
        value = json.loads(path.read_bytes())
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise VerificationError("the installed payload manifest is invalid") from error
    if not isinstance(value, dict):
        raise VerificationError("the installed payload manifest is not an object")
    return value


def _verify_owner(metadata: os.stat_result, *, system: bool) -> None:
    expected_uid = 0 if system else os.geteuid()
    if metadata.st_uid != expected_uid or (system and metadata.st_gid != 0):
        raise VerificationError("an installed package-owned entry has unexpected ownership")


def _verify_modes(prefix: Path) -> None:
    manifest_path = prefix / "share" / "doc" / PACKAGE_NAME / "PAYLOAD-MANIFEST.v1.json"
    manifest = _read_manifest(manifest_path)
    layout = manifest.get("layout")
    if layout not in ("fhs-system", "portable-user-prefix"):
        raise VerificationError("the installed payload manifest has an unknown layout")
    system = layout == "fhs-system"
    if manifest.get("format") != "org.wobbegong.private-payload-manifest/v1":
        raise VerificationError("the installed payload manifest has an unknown format")
    if manifest.get("package") != PACKAGE_NAME or manifest.get("version") != PACKAGE_VERSION:
        raise VerificationError("the installed payload manifest identifies another package")
    for field in (
        "automatic_update_activation",
        "distribution_authorized",
        "end_to_end_encryption",
        "public_release",
        "remote_delivery",
        "service_installed",
        "shared_compute",
    ):
        if manifest.get(field) is not False:
            raise VerificationError("an installed payload promotion boundary is not closed")
    if manifest.get("artifact_scope") != "private-internal-plaintext-prototype":
        raise VerificationError("the installed payload scope is invalid")

    records = manifest.get("files")
    if not isinstance(records, list) or len(records) > 128:
        raise VerificationError("the installed payload manifest file list is invalid")
    expected_relative = _expected_relative_files(portable=not system)
    seen: set[str] = set()
    mapped_files: set[Path] = {manifest_path}
    for record in records:
        if not isinstance(record, dict) or set(record) != {"mode", "origin", "path", "sha256", "size"}:
            raise VerificationError("an installed payload manifest record is invalid")
        relative = record.get("path")
        mode_text = record.get("mode")
        digest = record.get("sha256")
        size = record.get("size")
        expected_mode = "0755" if relative in {
            "bin/wobbegong-local",
            "bin/wobbegong-headless",
            f"lib/{PACKAGE_NAME}/wobbegong-local",
            f"lib/{PACKAGE_NAME}/wobbegong-headless",
            "usr/bin/wobbegong-local",
            "usr/bin/wobbegong-headless",
            f"usr/lib/{PACKAGE_NAME}/wobbegong-local",
            f"usr/lib/{PACKAGE_NAME}/wobbegong-headless",
        } else "0644"
        if (
            not isinstance(relative, str)
            or relative not in expected_relative
            or relative in seen
            or not isinstance(mode_text, str)
            or mode_text != expected_mode
            or not isinstance(record.get("origin"), str)
            or not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or not isinstance(size, int)
            or isinstance(size, bool)
            or not 0 <= size <= 2 * 1024 * 1024
        ):
            raise VerificationError("an installed payload manifest record is invalid")
        seen.add(relative)
        parts = PurePosixPath(relative).parts
        if system:
            if not parts or parts[0] != "usr":
                raise VerificationError("a system payload path is outside /usr")
            parts = parts[1:]
        path = prefix.joinpath(*parts)
        metadata = os.lstat(path)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size != size
            or stat.S_IMODE(metadata.st_mode) != int(mode_text, 8)
            or stat.S_IMODE(metadata.st_mode) & 0o6022
            or _sha256(path) != digest
        ):
            raise VerificationError("an installed payload file differs from its manifest")
        _verify_owner(metadata, system=system)
        mapped_files.add(path)
    if seen != expected_relative:
        raise VerificationError("the installed payload manifest file set is incomplete")
    _verify_owner(os.lstat(manifest_path), system=system)

    expected_directories: set[Path] = set()
    for path in mapped_files:
        parent = path.parent
        stop = prefix if not system else (
            prefix / "bin" if path.parent == prefix / "bin" else
            prefix / "lib" if (prefix / "lib") in path.parents else
            prefix / "share" / "doc"
        )
        while parent != stop:
            expected_directories.add(parent)
            parent = parent.parent

    roots = [prefix] if not system else [
        prefix / "lib" / PACKAGE_NAME,
        prefix / "share" / "doc" / PACKAGE_NAME,
    ]
    actual_files = {prefix / "bin" / "wobbegong-local", prefix / "bin" / "wobbegong-headless"} if system else set()
    actual_directories: set[Path] = set()
    for root in roots:
        root_metadata = os.lstat(root)
        if not stat.S_ISDIR(root_metadata.st_mode) or stat.S_ISLNK(root_metadata.st_mode):
            raise VerificationError("an installed package-owned root is invalid")
        for directory, names, filenames in os.walk(root, topdown=True, followlinks=False):
            directory_path = Path(directory)
            directory_metadata = os.lstat(directory_path)
            if (
                not stat.S_ISDIR(directory_metadata.st_mode)
                or stat.S_ISLNK(directory_metadata.st_mode)
                or stat.S_IMODE(directory_metadata.st_mode) != 0o755
            ):
                raise VerificationError("an installed package-owned directory is invalid")
            _verify_owner(directory_metadata, system=system)
            if directory_path != prefix:
                actual_directories.add(directory_path)
            for name in names:
                child_metadata = os.lstat(directory_path / name)
                if not stat.S_ISDIR(child_metadata.st_mode) or stat.S_ISLNK(child_metadata.st_mode):
                    raise VerificationError("an installed package-owned directory entry is invalid")
            actual_files.update(directory_path / name for name in filenames)
    if actual_files != mapped_files or actual_directories != expected_directories:
        raise VerificationError("the installed package-owned layout contains missing or unexpected entries")


def _activation_check(prefix: Path, environment: dict[str, str]) -> None:
    library = prefix / "lib" / PACKAGE_NAME
    code = (
        "import sys;"
        f"sys.path.insert(0,{os.fspath(library)!r});"
        "from wobbegong_local.updater import ACTIVATION_AVAILABLE,ActivationDecision;"
        "raise SystemExit(0 if ACTIVATION_AVAILABLE is False and ActivationDecision().allowed is False else 1)"
    )
    _run(["/usr/bin/python3", "-I", "-B", "-c", code], environment=environment)


def _normal_server(client: Path, state: Path, environment: dict[str, str]) -> str:
    process = _start([os.fspath(client), "--port", "0", "--state", os.fspath(state)], environment)
    try:
        ready = _readline(process)
        match = READY_RE.fullmatch(ready)
        if match is None:
            raise VerificationError("the installed client emitted an invalid ready address")
        port = int(match.group(1))
        _readline(process)
        warning = _readline(process)
        if warning != "No E2EE or remote delivery is active; do not enter sensitive content.":
            raise VerificationError("the installed client omitted its plaintext warning")
        _assert_loopback_listener(port)
        status, headers, page = _request(port, "/")
        if status != 200 or b"Messages are stored as local plaintext demo data" not in page:
            raise VerificationError("the installed bundled interface is unavailable or mislabeled")
        csp = headers.get("content-security-policy", "")
        if "default-src 'self'" not in csp or headers.get("cache-control") != "no-store":
            raise VerificationError("the installed interface omitted required browser policy headers")
        status, _, _ = _request(port, "/api/snapshot")
        if status != 403:
            raise VerificationError("the installed data API accepted an unauthenticated request")
        status, _, session = _request(port, "/session.js", {"Sec-Fetch-Site": "same-origin"})
        session_match = SESSION_RE.fullmatch(session.decode("ascii")) if status == 200 else None
        if session_match is None:
            raise VerificationError("the installed browser session bootstrap is unavailable")
        capability = json.loads(session_match.group(1))
        status, _, snapshot_bytes = _request(
            port,
            "/api/snapshot",
            {"Sec-Fetch-Site": "same-origin", "X-Wobbegong-Session": capability},
        )
        snapshot = json.loads(snapshot_bytes) if status == 200 else None
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get("messages"), list):
            raise VerificationError("the installed authorized snapshot route failed")
    finally:
        _stop(process)
    if not state.is_file():
        raise VerificationError("the installed client did not create durable plaintext state")
    if stat.S_IMODE(state.stat().st_mode) != 0o600 or stat.S_IMODE(state.parent.stat().st_mode) != 0o700:
        raise VerificationError("the installed client state is not private to its user")
    state_bytes = state.read_bytes()
    if b'"messages"' not in state_bytes:
        raise VerificationError("the installed client state is not the expected plaintext JSON")
    return _sha256(state)


def _headless(headless: Path, root: Path, environment: dict[str, str]) -> None:
    state = root / "headless-state" / "local-client.json"
    discovery = root / "headless-state" / "headless.json"
    command = [
        os.fspath(headless),
        "serve",
        "--port",
        "0",
        "--state",
        os.fspath(state),
        "--discovery-file",
        os.fspath(discovery),
    ]
    process = _start(command, environment)
    try:
        match = HEADLESS_RE.fullmatch(_readline(process))
        if match is None:
            raise VerificationError("the installed headless service emitted an invalid address")
        url = match.group(1)
        warning = _readline(process)
        if warning != "Discovery is same-user and loopback-only; message state remains plaintext.":
            raise VerificationError("the installed headless service omitted its plaintext warning")
        discovered = _run(
            [os.fspath(headless), "discover", "--discovery-file", os.fspath(discovery)],
            environment=environment,
        ).stdout.decode("utf-8").strip()
        if discovered != url:
            raise VerificationError("installed same-user discovery returned the wrong address")
        duplicate = subprocess.run(
            command,
            cwd="/",
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
        )
        if duplicate.returncode == 0:
            raise VerificationError("a duplicate installed headless instance was accepted")
    finally:
        _stop(process)
    if discovery.exists():
        raise VerificationError("the installed headless descriptor survived clean shutdown")
    absent = subprocess.run(
        [os.fspath(headless), "discover", "--discovery-file", os.fspath(discovery)],
        cwd="/",
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
        check=False,
    )
    if absent.returncode == 0:
        raise VerificationError("installed discovery reported a stopped instance")


def verify(prefix: Path) -> None:
    if os.geteuid() == 0:
        raise VerificationError("run installed application checks as an unprivileged user")
    _verify_modes(prefix)
    client = prefix / "bin" / "wobbegong-local"
    headless = prefix / "bin" / "wobbegong-headless"
    with tempfile.TemporaryDirectory(prefix="wobbegong-installed-") as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        environment = _environment(root)
        for command in ([os.fspath(client), "--help"], [os.fspath(headless), "--help"]):
            _run(command, environment=environment)
        _activation_check(prefix, environment)
        state = root / "client-state" / "local-client.json"
        first_digest = _normal_server(client, state, environment)
        second_digest = _normal_server(client, state, environment)
        if first_digest != second_digest:
            raise VerificationError("installed restart changed durable state unexpectedly")
        _headless(headless, root, environment)
        package_library = prefix / "lib" / PACKAGE_NAME
        if list(package_library.rglob("__pycache__")) or list(package_library.rglob("*.pyc")):
            raise VerificationError("installed execution wrote bytecode into the package prefix")
        update_root = Path(environment["XDG_STATE_HOME"]) / "wobbegong" / "updates"
        if update_root.exists():
            raise VerificationError("installed execution enabled update state without configuration")


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify an installed private Wobbegong Local prototype.")
    parser.add_argument("--prefix", type=_parse_prefix, default=Path("/usr"))
    parsed = parser.parse_args(arguments)
    try:
        verify(parsed.prefix)
    except (OSError, UnicodeError, ValueError, VerificationError) as error:
        print(f"Installed Wobbegong verification failed: {error}", file=sys.stderr)
        return 1
    print("Installed Wobbegong private plaintext-prototype checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
