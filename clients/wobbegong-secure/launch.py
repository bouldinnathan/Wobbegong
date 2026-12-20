#!/usr/bin/env python3
"""Turnkey 127.0.0.1 launcher and capability-injecting loopback gateway for Wobbegong Secure.

Security invariants enforced by this module:
- Binds strictly to numeric IPv4 loopback (127.0.0.1) and validates upstream daemon IPC
  endpoints against numeric IPv4 loopback (127.0.0.1) as well.
- Rejects any HTTP request containing a URL query string with 401 Unauthorized.
- Reads <data-dir>/daemon-ipc.json server-side and injects X-Wbg-Capability on upstream
  requests to wbgd while protecting browser requests with an ephemeral
  HttpOnly; SameSite=Strict session cookie plus required X-Wbg-Ui-Request: 1 CSRF header.
- Also accepts direct X-Wbg-Capability authentication (verified in constant time).
- Emits strict Content-Security-Policy headers and never logs capabilities, paths, or payloads.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hmac
import http.client
from http import cookies
import http.server
import json
import os
from pathlib import Path
import secrets
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import unquote
import webbrowser

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_UI_PORT = 18420
DEFAULT_LISTEN_ADDR = "127.0.0.1:0"
CAPABILITY_HEADER = "X-Wbg-Capability"
CSRF_HEADER = "X-Wbg-Ui-Request"
SESSION_COOKIE_NAME = "wbg_ui_session"
MAX_REQUEST_BODY_BYTES = 64 * 1024 * 1024  # 64 MiB ceiling for base64 media uploads
MAX_DAEMON_IPC_BYTES = 4096
QUERY_DELIMITER = "\x3f"  # ASCII 63; any URL query component is strictly forbidden

STRICT_CSP = (
    "default-src 'self'; "
    "img-src 'self' blob: data:; "
    "media-src 'self' blob:; "
    "connect-src 'self'; "
    "style-src 'self' 'unsafe-inline'"
)

UI_DIR = Path(__file__).resolve().parent / "ui"
STATIC_ASSETS: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/theme.js": ("theme.js", "application/javascript; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/gif-doggie.gif": ("gif-doggie.gif", "image/gif"),
    "/gif-coffee.gif": ("gif-coffee.gif", "image/gif"),
    "/gif-sprinting.gif": ("gif-sprinting.gif", "image/gif"),
}


class LoopbackSecurityError(ValueError):
    """Raised when any bind address, Host header, or IPC URL violates 127.0.0.1 loopback."""


class DaemonStartupError(RuntimeError):
    """Raised when wbgd cannot be located, started, or attached cleanly."""


@dataclass(frozen=True)
class DaemonIpcConfig:
    """Parsed and validated <data-dir>/daemon-ipc.json descriptor."""

    api_url: str
    host: str
    port: int
    capability: str


def validate_loopback_host(host: str) -> str:
    """Allow strictly numeric IPv4 loopback 127.0.0.1 and reject all other hosts."""
    cleaned = host.strip()
    if cleaned != LOOPBACK_HOST:
        raise LoopbackSecurityError(
            f"Refusing non-loopback host {cleaned!r}; only numeric IPv4 {LOOPBACK_HOST} is permitted"
        )
    return LOOPBACK_HOST


def parse_loopback_host_port(addr: str, *, allow_zero_port: bool = True) -> tuple[str, int]:
    """Parse '<host>:<port>' and enforce numeric IPv4 loopback 127.0.0.1."""
    raw = addr.strip()
    if raw.startswith("[") or raw.count(":") != 1:
        raise LoopbackSecurityError(
            f"Refusing address {raw!r}; expected numeric IPv4 {LOOPBACK_HOST}:<port>"
        )
    host_part, port_part = raw.split(":", 1)
    validate_loopback_host(host_part)
    if not (0 < len(port_part) <= 5 and port_part.isascii() and port_part.isdigit()):
        raise LoopbackSecurityError(f"Invalid numeric port in {raw!r}")
    port = int(port_part, 10)
    min_port = 0 if allow_zero_port else 1
    if port < min_port or port > 65535:
        raise LoopbackSecurityError(f"Port {port} out of valid range [{min_port}, 65535]")
    return LOOPBACK_HOST, port


def _loopback_authority_port(authority: str) -> int | None:
    authority = authority.strip()
    if authority == LOOPBACK_HOST:
        return 80
    if not authority.startswith(f"{LOOPBACK_HOST}:"):
        return None
    try:
        _, port = parse_loopback_host_port(authority, allow_zero_port=False)
        return port
    except LoopbackSecurityError:
        return None


def validate_capability_hex(capability: str) -> str:
    """Validate that a capability token is a 64-character hexadecimal secret."""
    if not isinstance(capability, str) or len(capability) != 64:
        raise LoopbackSecurityError("Daemon IPC capability must be a 64-character hex token")
    try:
        bytes.fromhex(capability)
    except ValueError as exc:
        raise LoopbackSecurityError("Daemon IPC capability contains non-hex characters") from exc
    return capability


def load_daemon_ipc(data_dir: Path) -> DaemonIpcConfig:
    """Read and strictly validate <data-dir>/daemon-ipc.json without logging secrets."""
    ipc_file = data_dir / "daemon-ipc.json"
    invalid = "Invalid local daemon control file"
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if os.name == "posix":
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    else:
        metadata = ipc_file.lstat()
        if (not stat.S_ISREG(metadata.st_mode)
                or getattr(metadata, "st_file_attributes", 0)
                & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise LoopbackSecurityError(invalid)
    try:
        fd = os.open(ipc_file, flags)
    except FileNotFoundError:
        raise
    except OSError:
        raise LoopbackSecurityError(invalid) from None
    with os.fdopen(fd, "rb") as descriptor:
        metadata = os.fstat(descriptor.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_DAEMON_IPC_BYTES:
            raise LoopbackSecurityError(invalid)
        if os.name == "posix" and (metadata.st_mode & 0o077 or metadata.st_uid != os.geteuid()
                                  or metadata.st_nlink != 1):
            raise LoopbackSecurityError(invalid)
        raw = descriptor.read(MAX_DAEMON_IPC_BYTES + 1)
    if len(raw) > MAX_DAEMON_IPC_BYTES:
        raise LoopbackSecurityError(invalid)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise LoopbackSecurityError(invalid) from None
    if not isinstance(payload, dict):
        raise LoopbackSecurityError("daemon-ipc.json root must be a JSON object")

    api_url = payload.get("api_url")
    capability = payload.get("capability")
    if not isinstance(api_url, str):
        raise LoopbackSecurityError("daemon-ipc.json missing string 'api_url'")
    if QUERY_DELIMITER in api_url or "#" in api_url or "@" in api_url:
        raise LoopbackSecurityError("daemon-ipc.json api_url contains forbidden URL components")

    prefix = "http://"
    if not api_url.startswith(prefix):
        raise LoopbackSecurityError("daemon-ipc.json api_url must use http://127.0.0.1:<port>")
    authority = api_url[len(prefix) :].rstrip("/")
    if "/" in authority:
        raise LoopbackSecurityError("daemon-ipc.json api_url must not include a path suffix")

    host, port = parse_loopback_host_port(authority, allow_zero_port=False)
    validated_cap = validate_capability_hex(capability)
    return DaemonIpcConfig(
        api_url=f"http://{host}:{port}",
        host=host,
        port=port,
        capability=validated_cap,
    )


def probe_daemon_status(ipc: DaemonIpcConfig, timeout: float = 1.5) -> bool:
    """Return True if wbgd responds 200 OK on GET /api/v1/status with the IPC capability."""
    conn = http.client.HTTPConnection(ipc.host, ipc.port, timeout=timeout)
    try:
        conn.request(
            "GET",
            "/api/v1/status",
            headers={CAPABILITY_HEADER: ipc.capability, "Accept": "application/json"},
        )
        resp = conn.getresponse()
        resp.read()
        return resp.status == 200
    except OSError:
        return False
    except http.client.HTTPException:
        return False
    finally:
        conn.close()


def daemon_publishes_public_handles(ipc: DaemonIpcConfig, timeout: float = 1.5) -> bool:
    """Check the active daemon's handle setting before reusing an opt-in session."""
    conn = http.client.HTTPConnection(ipc.host, ipc.port, timeout=timeout)
    try:
        conn.request(
            "GET",
            "/api/v1/status",
            headers={CAPABILITY_HEADER: ipc.capability, "Accept": "application/json"},
        )
        resp = conn.getresponse()
        if resp.status != 200:
            return False
        raw = resp.read(1_048_577)
        if len(raw) > 1_048_576:
            return False
        status = json.loads(raw)
        return isinstance(status, dict) and status.get("public_handle_publication_enabled") is True
    except (OSError, http.client.HTTPException, ValueError, UnicodeError):
        return False
    finally:
        conn.close()


def locate_daemon_binary(explicit_bin: str | None) -> Path:
    """Locate the wbgd binary from --daemon-bin, cargo target dirs, or PATH."""
    if explicit_bin:
        candidate = Path(explicit_bin).expanduser().resolve()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
        raise DaemonStartupError("Specified --daemon-bin executable does not exist or is not executable")

    repo_root = Path(__file__).resolve().parents[2]
    for profile in ("release", "debug"):
        candidate = repo_root / "target" / profile / "wbgd"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate

    which_path = shutil.which("wbgd")
    if which_path:
        return Path(which_path).resolve()

    raise DaemonStartupError(
        "Could not locate wbgd binary (checked target/release/wbgd, target/debug/wbgd, and PATH). "
        "Build crates/wbg-daemon or pass --attach with a running daemon."
    )


class WbgGatewayHandler(http.server.BaseHTTPRequestHandler):
    """Loopback HTTP/1.1 handler serving static UI assets and proxying /api/v1/* to wbgd."""

    protocol_version = "HTTP/1.1"
    server: "WbgGatewayServer"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Suppress request logging so paths, capabilities, and metadata never enter logs."""
        return

    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", STRICT_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_json_error(self, status_code: int, error_code: str) -> None:
        body = json.dumps({"error": error_code}).encode("utf-8")
        self.send_response(status_code)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True

    def _verify_loopback_peer_and_host(self) -> bool:
        peer_ip = self.client_address[0] if self.client_address else ""
        if peer_ip != LOOPBACK_HOST:
            self._send_json_error(403, "non_loopback_peer")
            return False

        host_header = self.headers.get("Host")
        if host_header is not None and _loopback_authority_port(host_header) is None:
            self._send_json_error(403, "invalid_host_header")
            return False
        return True

    def _reject_if_query_present(self) -> bool:
        if QUERY_DELIMITER in self.path:
            self._send_json_error(401, "unauthorized")
            return True
        return False

    def _browser_loopback_port(self) -> int | None:
        # A loopback tunnel can remap the browser port without changing Host.
        port = _loopback_authority_port(self.headers.get("Host", ""))
        if port is None:
            return None
        origin = self.headers.get("Origin")
        if origin is not None:
            origin = origin.strip()
            if not origin.startswith("http://") or _loopback_authority_port(origin.removeprefix("http://")) != port:
                return None
        return port

    def _is_authorized_api_call(self) -> bool:
        if self.headers.get("Origin") is not None and self._browser_loopback_port() is None:
            return False

        expected_cap = self.server.daemon_ipc.capability
        direct_cap = self.headers.get(CAPABILITY_HEADER)
        if direct_cap is not None:
            return hmac.compare_digest(direct_cap.encode("utf-8"), expected_cap.encode("utf-8"))

        csrf_flag = self.headers.get(CSRF_HEADER, "")
        if csrf_flag != "1":
            return False
        return self._has_ui_session_cookie()

    def _has_ui_session_cookie(self) -> bool:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return False
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except cookies.CookieError:
            return False
        morsel = jar.get(SESSION_COOKIE_NAME)
        if morsel is None:
            return False
        return hmac.compare_digest(
            morsel.value.encode("utf-8"),
            self.server.ui_session_token.encode("utf-8"),
        )

    def _serve_static_asset(self, route: str, head_only: bool = False) -> None:
        if route == "/favicon.ico":
            self.send_response(204)
            self._send_security_headers()
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        entry = STATIC_ASSETS.get(route)
        if entry is None:
            self._send_json_error(404, "not_found")
            return

        filename, content_type = entry
        asset_path = (self.server.ui_dir / filename).resolve()
        if asset_path.parent != self.server.ui_dir.resolve() or not asset_path.is_file():
            self._send_json_error(404, "not_found")
            return

        payload = asset_path.read_bytes()
        self.send_response(200)
        self._send_security_headers()
        if route in ("/", "/index.html"):
            cookie_val = (
                f"{SESSION_COOKIE_NAME}={self.server.ui_session_token}; "
                "Path=/; HttpOnly; SameSite=Strict"
            )
            self.send_header("Set-Cookie", cookie_val)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if not head_only:
            self.wfile.write(payload)
            self.wfile.flush()

    def _read_bounded_body(self) -> bytes | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        if not raw_len.strip().isdigit():
            self._send_json_error(400, "invalid_content_length")
            return None
        length = int(raw_len.strip(), 10)
        if length > MAX_REQUEST_BODY_BYTES:
            self._send_json_error(413, "payload_too_large")
            return None
        if length == 0:
            return b""
        return self.rfile.read(length)

    def _proxy_api_request(self, method: str) -> None:
        if not self._is_authorized_api_call():
            self._send_json_error(401, "unauthorized")
            return

        clean_path = self.path
        if QUERY_DELIMITER in clean_path:
            self._send_json_error(401, "unauthorized")
            return
        # Match the daemon's segment decoding before adding its owner capability.
        segments = [unquote(segment) for segment in clean_path.split("/") if segment]
        if segments[:3] in (["api", "v1", "ui"], ["api", "v1", "host"]):
            self._send_json_error(404, "not_found")
            return

        body: bytes = b""
        if method == "POST":
            maybe_body = self._read_bounded_body()
            if maybe_body is None:
                return
            body = maybe_body

        ipc = self.server.daemon_ipc
        is_event_stream = method == "POST" and clean_path == "/api/v1/events"
        timeout = None if is_event_stream else 30.0

        upstream_headers = {
            CAPABILITY_HEADER: ipc.capability,
            "Accept": "application/x-ndjson" if is_event_stream else "application/json",
            "Connection": "close",
        }
        if method == "POST":
            upstream_headers["Content-Type"] = self.headers.get(
                "Content-Type", "application/json"
            )
            upstream_headers["Content-Length"] = str(len(body))

        conn = http.client.HTTPConnection(ipc.host, ipc.port, timeout=timeout)
        self.server.register_upstream(conn)
        try:
            conn.request(method, clean_path, body=body if method == "POST" else None, headers=upstream_headers)
            resp = conn.getresponse()
            resp_ctype = resp.getheader("Content-Type", "application/json")

            if is_event_stream and resp.status == 200:
                self._relay_ndjson_stream(resp, resp_ctype)
                return

            resp_body = resp.read()
            self.send_response(resp.status)
            self._send_security_headers()
            self.send_header("Content-Type", resp_ctype)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)
            self.wfile.flush()
        except (OSError, http.client.HTTPException):
            if not self.wfile.closed:
                try:
                    self._send_json_error(502, "daemon_unreachable")
                except OSError:
                    pass
        finally:
            self.server.unregister_upstream(conn)
            conn.close()

    def _relay_ndjson_stream(
        self, upstream_resp: http.client.HTTPResponse, content_type: str
    ) -> None:
        self.send_response(200)
        self._send_security_headers()
        self.send_header("Content-Type", content_type or "application/x-ndjson")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        try:
            while not self.server.shutting_down.is_set():
                line = upstream_resp.readline()
                if not line:
                    break
                chunk_header = f"{len(line):x}\r\n".encode("ascii")
                self.wfile.write(chunk_header)
                self.wfile.write(line)
                self.wfile.write(b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except OSError:
            pass

    def _proxy_video(self, head_only: bool) -> None:
        if (
            self._browser_loopback_port() is None
            or self.headers.get("Sec-Fetch-Site") != "same-origin"
            or self.headers.get("Sec-Fetch-Dest") != "video"
            or not self._has_ui_session_cookie()
        ):
            self._send_json_error(401, "unauthorized")
            return
        ipc = self.server.daemon_ipc
        headers = {CAPABILITY_HEADER: ipc.capability, "Connection": "close"}
        byte_range = self.headers.get("Range")
        if byte_range is not None:
            headers["Range"] = byte_range
        conn = http.client.HTTPConnection(ipc.host, ipc.port, timeout=30.0)
        self.server.register_upstream(conn)
        sent_headers = False
        cancel_socket = None
        resp = None
        try:
            conn.request("HEAD" if head_only else "GET", self.path, headers=headers)
            cancel_socket = self.server.watch_video(self.connection, conn)
            resp = conn.getresponse()
            self.send_response(resp.status)
            self._send_security_headers()
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Connection", "close")
            for header in ("Content-Type", "Content-Length", "Content-Range", "Accept-Ranges"):
                value = resp.getheader(header)
                if value is not None:
                    self.send_header(header, value)
            self.end_headers()
            sent_headers = True
            if not head_only:
                while chunk := resp.read(64 * 1024):
                    self.wfile.write(chunk)
                    self.wfile.flush()
        except (OSError, http.client.HTTPException):
            cancelled = cancel_socket is not None and cancel_socket.fileno() < 0
            if not cancelled and not sent_headers and not self.wfile.closed:
                self._send_json_error(502, "daemon_unreachable")
        finally:
            self.close_connection = True
            self.server.unwatch_video(self.connection)
            self.server.unregister_upstream(conn)
            if resp is not None:
                resp.close()
            conn.close()

    def do_HEAD(self) -> None:  # noqa: N802
        if not self._verify_loopback_peer_and_host():
            return
        if self._reject_if_query_present():
            return
        if self.path.startswith("/media/video/"):
            self._proxy_video(head_only=True)
            return
        if self.path.startswith("/api/v1/"):
            self._send_json_error(405, "method_not_allowed")
            return
        self._serve_static_asset(self.path, head_only=True)

    def do_GET(self) -> None:  # noqa: N802
        if not self._verify_loopback_peer_and_host():
            return
        if self._reject_if_query_present():
            return
        if self.path.startswith("/media/video/"):
            self._proxy_video(head_only=False)
            return
        if self.path.startswith("/api/v1/"):
            self._proxy_api_request("GET")
            return
        self._serve_static_asset(self.path, head_only=False)

    def do_POST(self) -> None:  # noqa: N802
        if not self._verify_loopback_peer_and_host():
            return
        if self._reject_if_query_present():
            return
        if self.path.startswith("/api/v1/"):
            self._proxy_api_request("POST")
            return
        self._send_json_error(405, "method_not_allowed")

    def _reject_unsupported_method(self) -> None:
        if not self._verify_loopback_peer_and_host():
            return
        if self._reject_if_query_present():
            return
        self._send_json_error(405, "method_not_allowed")

    do_PUT = _reject_unsupported_method  # noqa: N815
    do_DELETE = _reject_unsupported_method  # noqa: N815
    do_PATCH = _reject_unsupported_method  # noqa: N815
    do_OPTIONS = _reject_unsupported_method  # noqa: N815


class WbgGatewayServer(http.server.ThreadingHTTPServer):
    """Multi-threaded numeric IPv4 loopback gateway for Wobbegong Secure UI."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        ui_host: str,
        ui_port: int,
        daemon_ipc: DaemonIpcConfig,
        ui_dir: Path = UI_DIR,
    ) -> None:
        validated_host = validate_loopback_host(ui_host)
        if ui_port < 0 or ui_port > 65535:
            raise LoopbackSecurityError(f"Invalid UI port {ui_port}")
        if validate_loopback_host(daemon_ipc.host) != LOOPBACK_HOST:
            raise LoopbackSecurityError("Upstream daemon host must be 127.0.0.1")

        self.daemon_ipc = daemon_ipc
        self.ui_dir = ui_dir.resolve()
        self.ui_session_token = secrets.token_hex(32)
        self.shutting_down = threading.Event()
        self._upstreams_lock = threading.Lock()
        self._active_upstreams: set[http.client.HTTPConnection] = set()
        self._video_streams: dict[socket.socket, socket.socket] = {}
        super().__init__((validated_host, ui_port), WbgGatewayHandler)

    @property
    def ui_url(self) -> str:
        return f"http://{LOOPBACK_HOST}:{self.server_port}/"

    def register_upstream(self, conn: http.client.HTTPConnection) -> None:
        with self._upstreams_lock:
            self._active_upstreams.add(conn)

    def unregister_upstream(self, conn: http.client.HTTPConnection) -> None:
        with self._upstreams_lock:
            self._active_upstreams.discard(conn)

    def watch_video(self, browser: socket.socket, conn: http.client.HTTPConnection) -> socket.socket:
        """Keep a shutdown handle even after getresponse transfers the socket to the body."""
        with self._upstreams_lock:
            if self.shutting_down.is_set() or conn.sock is None:
                raise ConnectionAbortedError()
            handle = conn.sock.dup()
            self._video_streams[browser] = handle
            return handle

    def unwatch_video(self, browser: socket.socket) -> None:
        with self._upstreams_lock:
            handle = self._video_streams.pop(browser, None)
            if handle is not None:
                handle.close()

    def _cancel_video_locked(self, browser: socket.socket) -> None:
        with self._video_streams.pop(browser) as handle:
            try:
                handle.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def service_actions(self) -> None:
        """Use the existing server tick to interrupt blocking video reads."""
        with self._upstreams_lock:
            if not self._video_streams:
                return
            # Only one bodyless request is served on this socket. EOF, a
            # reset or additional input all end the current video request.
            try:
                with selectors.DefaultSelector() as players:
                    for browser in self._video_streams:
                        players.register(browser, selectors.EVENT_READ)
                    ready = players.select(0)
            except (OSError, ValueError):
                # The upstream socket still has its normal read timeout.
                return
            for key, _ in ready:
                self._cancel_video_locked(key.fileobj)

    def shutdown_cleanly(self) -> None:
        """Abort active streaming upstream sockets and stop the HTTP server."""
        self.shutting_down.set()
        with self._upstreams_lock:
            upstreams = list(self._active_upstreams)
            self._active_upstreams.clear()
            for browser in list(self._video_streams):
                self._cancel_video_locked(browser)
        for conn in upstreams:
            sock = getattr(conn, "sock", None)
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass
        self.shutdown()
        self.server_close()


def ensure_daemon(
    data_dir: Path,
    *,
    daemon_bin: str | None = None,
    listen_addr: str = DEFAULT_LISTEN_ADDR,
    publish_public_handles: bool = False,
    attach_only: bool = False,
    startup_timeout: float = 15.0,
) -> tuple[DaemonIpcConfig, subprocess.Popen[bytes] | None]:
    """Attach to an existing wbgd in data_dir or spawn a fresh loopback wbgd child."""
    parse_loopback_host_port(listen_addr, allow_zero_port=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(data_dir, 0o700)
    except OSError:
        pass

    try:
        existing_ipc = load_daemon_ipc(data_dir)
        if probe_daemon_status(existing_ipc):
            if publish_public_handles and not daemon_publishes_public_handles(existing_ipc):
                raise DaemonStartupError(
                    "The running wbgd has public handle publication off. Stop it and relaunch with --publish-public-handles."
                )
            return existing_ipc, None
    except (FileNotFoundError, ValueError, OSError):
        if attach_only:
            raise DaemonStartupError(
                "Could not attach to an active wbgd instance from daemon-ipc.json"
            ) from None

    if attach_only:
        raise DaemonStartupError("Existing daemon-ipc.json did not respond on 127.0.0.1")

    bin_path = locate_daemon_binary(daemon_bin)
    cmd = [
        str(bin_path),
        "--data-dir",
        str(data_dir),
        "--listen-addr",
        listen_addr,
    ]
    if publish_public_handles:
        cmd.append("--publish-public-handles")
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    deadline = time.monotonic() + startup_timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise DaemonStartupError(f"wbgd exited prematurely with code {proc.returncode}")
        try:
            ipc = load_daemon_ipc(data_dir)
            if probe_daemon_status(ipc, timeout=0.75):
                return ipc, proc
        except (FileNotFoundError, ValueError, OSError):
            pass
        time.sleep(0.1)

    proc.terminate()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
    raise DaemonStartupError("Timed out waiting for wbgd to publish healthy daemon-ipc.json")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Wobbegong Secure 127.0.0.1 launcher and capability-injecting UI gateway"
    )
    default_data_dir = Path.home() / ".local" / "share" / "wobbegong-secure"
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=default_data_dir,
        help="Directory containing vault.db and daemon-ipc.json",
    )
    parser.add_argument(
        "--ui-host",
        default=LOOPBACK_HOST,
        help="Loopback bind host for UI gateway (strictly 127.0.0.1)",
    )
    parser.add_argument(
        "--ui-port",
        type=int,
        default=DEFAULT_UI_PORT,
        help="Loopback TCP port for UI gateway (0 selects an ephemeral port)",
    )
    parser.add_argument(
        "--daemon-bin",
        default=None,
        help="Path to wbgd binary (auto-detects target/{release,debug}/wbgd if omitted)",
    )
    parser.add_argument(
        "--attach",
        action="store_true",
        help="Attach only to an already-running wbgd via <data-dir>/daemon-ipc.json",
    )
    parser.add_argument(
        "--listen-addr",
        default=DEFAULT_LISTEN_ADDR,
        help="Overlay listen address passed to wbgd when spawning (127.0.0.1:<port>)",
    )
    parser.add_argument(
        "--publish-public-handles",
        action="store_true",
        help="Publish discoverable user@domain identity and route cards",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the default web browser",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        validate_loopback_host(args.ui_host)
        parse_loopback_host_port(args.listen_addr, allow_zero_port=True)
        if args.ui_port < 0 or args.ui_port > 65535:
            raise LoopbackSecurityError(f"Invalid --ui-port {args.ui_port}")
    except LoopbackSecurityError as exc:
        sys.stderr.write(f"Security error: {exc}\n")
        return 2

    daemon_proc: subprocess.Popen[bytes] | None = None
    gateway: WbgGatewayServer | None = None
    try:
        ipc, daemon_proc = ensure_daemon(
            args.data_dir.expanduser().resolve(),
            daemon_bin=args.daemon_bin,
            listen_addr=args.listen_addr,
            publish_public_handles=args.publish_public_handles,
            attach_only=args.attach,
        )
        gateway = WbgGatewayServer(
            ui_host=args.ui_host,
            ui_port=args.ui_port,
            daemon_ipc=ipc,
            ui_dir=UI_DIR,
        )
    except (LoopbackSecurityError, DaemonStartupError) as exc:
        sys.stderr.write(f"Startup error: {exc}\n")
        if daemon_proc is not None and daemon_proc.poll() is None:
            daemon_proc.terminate()
        return 1

    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: object) -> None:
        stop_event.set()
        if gateway is not None:
            threading.Thread(target=gateway.shutdown_cleanly, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    sys.stdout.write(f"Wobbegong Secure UI listening on {gateway.ui_url}\n")
    sys.stdout.flush()

    if not args.no_browser:
        with contextlib_suppress_oserror():
            webbrowser.open(gateway.ui_url)

    try:
        gateway.serve_forever(poll_interval=0.2)
    finally:
        if not gateway.shutting_down.is_set():
            gateway.shutdown_cleanly()
        if daemon_proc is not None and daemon_proc.poll() is None:
            daemon_proc.terminate()
            try:
                daemon_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                daemon_proc.kill()
    return 0


class contextlib_suppress_oserror:
    """Minimal context manager suppressing browser-launch OS errors in headless sessions."""

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: type[BaseException] | None, *_rest: object) -> bool:
        return exc_type is not None and issubclass(exc_type, Exception)


if __name__ == "__main__":
    raise SystemExit(main())
