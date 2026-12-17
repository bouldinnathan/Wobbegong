"""Loopback-only HTTP adapter for the local-first Wobbegong client.

The adapter serves bundled static assets and exposes narrow JSON mutations over
the :class:`~wobbegong_local.store.LocalClientStore`.  It deliberately has no
outbound HTTP client, peer, homeserver, cryptography, file-upload, workload, or
economic endpoint.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import sys
import threading
from collections.abc import Mapping
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Any, ClassVar
from urllib.parse import SplitResult, parse_qsl, urlsplit

from .models import (
    ConflictError,
    LimitError,
    LocalClientError,
    NotFoundError,
    StateError,
    ValidationError,
)
from .store import LocalClientStore


MAX_REQUEST_BYTES = 16 * 1024
MAX_SEARCH_RESULTS = 20
SESSION_HEADER = "X-Wobbegong-Session"
SESSION_SCRIPT_PATH = "/session.js"
STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/styles.css": "styles.css",
    "/app.js": "app.js",
    "/demo-state.js": "demo-state.js",
}
STATIC_CONTENT_TYPES = {
    "index.html": "text/html; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "demo-state.js": "application/javascript; charset=utf-8",
}
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'none'; connect-src 'self'; "
        "font-src 'self'; form-action 'self'; frame-ancestors 'none'; "
        "img-src 'self' data:; object-src 'none'; script-src 'self'; "
        "style-src 'self'"
    ),
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": (
        "camera=(), microphone=(), geolocation=(), display-capture=(), "
        "payment=(), usb=()"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


def _default_state_path(
    *,
    platform: str | None = None,
    environ: Mapping[str, str] | None = None,
    home: str | os.PathLike[str] | None = None,
) -> PurePath:
    """Return the native per-user state path without touching the filesystem.

    Optional inputs make every platform branch testable without constructing a
    host-incompatible concrete ``WindowsPath`` or mutating process globals.
    Environment overrides are honored only when they are absolute, as required
    by the XDG convention and expected for Windows ``LOCALAPPDATA``.
    """

    selected_platform = sys.platform if platform is None else platform
    selected_environ = os.environ if environ is None else environ
    path_type: type[PurePath] = (
        PureWindowsPath if selected_platform.startswith("win") else PurePosixPath
    )

    def absolute_environment_path(name: str) -> PurePath | None:
        value = selected_environ.get(name)
        if not value or "\0" in value:
            return None
        candidate = path_type(value)
        return candidate if candidate.is_absolute() else None

    def home_path() -> PurePath:
        supplied = Path.home() if home is None else home
        candidate = path_type(os.fspath(supplied))
        if not candidate.is_absolute():
            raise ValueError("the user home directory must be absolute")
        return candidate

    if selected_platform.startswith("win"):
        state_root = absolute_environment_path("LOCALAPPDATA")
        if state_root is None:
            state_root = home_path() / "AppData" / "Local"
        return state_root / "Wobbegong" / "local-client.json"
    if selected_platform == "darwin":
        return (
            home_path()
            / "Library"
            / "Application Support"
            / "Wobbegong"
            / "local-client.json"
        )

    state_root = absolute_environment_path("XDG_STATE_HOME")
    if state_root is None:
        state_root = home_path() / ".local" / "state"
    return state_root / "wobbegong" / "local-client.json"


def _web_root() -> Path:
    return Path(__file__).resolve(strict=True).parent.parent / "web"


def _reject_duplicate_json_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    """Build one JSON object while rejecting ambiguous duplicate members."""

    output: dict[str, object] = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("duplicate JSON object member")
        output[key] = value
    return output


def _reject_nonstandard_json_constant(_value: str) -> None:
    """Reject NaN and infinities, which are not part of the JSON grammar."""

    raise ValueError("non-standard JSON number")


class LocalClientHttpServer(ThreadingHTTPServer):
    """Threaded loopback server with one serialized durable model.

    ``capability`` is intentionally process-local and is never printed or
    persisted.  The generated session bootstrap exposes it only to a
    same-origin browser document; every data request must return it in a
    non-simple request header.
    """

    allow_reuse_address = False
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        store: LocalClientStore,
        web_root: Path,
    ) -> None:
        if address[0] != "127.0.0.1":
            raise ValueError("the local client server must bind to 127.0.0.1")
        self.store = store
        self.web_root = web_root.resolve(strict=True)
        self.store_lock = threading.RLock()
        self.capability = secrets.token_urlsafe(32)
        super().__init__(address, LocalClientRequestHandler)

    def server_bind(self) -> None:
        """Bind once, requesting Windows exclusive-address ownership."""

        exclusive_address_use = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive_address_use is not None:
            self.socket.setsockopt(socket.SOL_SOCKET, exclusive_address_use, 1)
        super().server_bind()


class LocalClientRequestHandler(BaseHTTPRequestHandler):
    """Strict same-origin routes for the bundled local client."""

    server: LocalClientHttpServer
    protocol_version = "HTTP/1.1"
    server_version = "WobbegongLocal/0"
    sys_version = ""

    _JSON_ROUTES: ClassVar[frozenset[str]] = frozenset(
        {
            "/api/select-channel",
            "/api/messages",
            "/api/reactions",
            "/api/threads",
            "/api/channels",
        }
    )

    def log_message(self, _format: str, *_arguments: object) -> None:
        """Avoid logging message/search content embedded in request targets."""

    def _send_headers(self, status: HTTPStatus, content_type: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()

    def _send_bytes(
        self,
        status: HTTPStatus,
        content_type: str,
        payload: bytes,
        *,
        include_body: bool = True,
    ) -> None:
        self._send_headers(status, content_type, len(payload))
        if include_body:
            self.wfile.write(payload)

    def _send_json(
        self,
        status: HTTPStatus,
        value: object,
        *,
        include_body: bool = True,
    ) -> None:
        payload = json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        self._send_bytes(
            status,
            "application/json; charset=utf-8",
            payload,
            include_body=include_body,
        )

    def _error(self, status: HTTPStatus, message: str) -> None:
        self._send_json(
            status,
            {"error": message},
            include_body=self.command != "HEAD",
        )

    def _header_values(self, name: str) -> list[str]:
        """Return every value so duplicate security headers fail closed."""

        return self.headers.get_all(name, [])

    def _expected_authority(self) -> str:
        host, port = self.server.server_address[:2]
        if port == 80:
            return str(host)
        return f"{host}:{port}"

    def _expected_origin(self) -> str:
        return f"http://{self._expected_authority()}"

    def _expected_host(self) -> bool:
        hosts = self._header_values("Host")
        return len(hosts) == 1 and hosts[0] == self._expected_authority()

    def _origin_matches_if_present(self) -> bool:
        origins = self._header_values("Origin")
        return not origins or (
            len(origins) == 1 and origins[0] == self._expected_origin()
        )

    def _public_request_allowed(self) -> bool:
        """Permit loopback navigation/assets, rejecting foreign Host/Origin."""

        return self._expected_host() and self._origin_matches_if_present()

    def _same_origin_browser_context(self, *, origin_required: bool) -> bool:
        """Validate browser-controlled origin/fetch metadata.

        Same-origin GET subresources commonly omit ``Origin``, so they must
        carry ``Sec-Fetch-Site: same-origin`` instead.  JSON mutations require
        an exact Origin.  Browsers do not let page JavaScript forge either
        header, which prevents a hostile web page from harvesting the dynamic
        bootstrap or invoking the loopback API.
        """

        if not self._expected_host():
            return False
        origins = self._header_values("Origin")
        fetch_sites = self._header_values("Sec-Fetch-Site")
        if len(origins) > 1 or len(fetch_sites) > 1:
            return False
        if origins and origins[0] != self._expected_origin():
            return False
        if fetch_sites and fetch_sites[0] != "same-origin":
            return False
        if origin_required:
            return len(origins) == 1
        return len(origins) == 1 or fetch_sites == ["same-origin"]

    def _authorized_api(self, *, origin_required: bool) -> bool:
        """Require same-origin metadata and the unlogged process capability."""

        if not self._same_origin_browser_context(origin_required=origin_required):
            return False
        supplied = self._header_values(SESSION_HEADER)
        if len(supplied) != 1:
            return False
        # Byte comparison accepts arbitrary header text without the ASCII-only
        # ``str`` comparison raising for a malicious non-ASCII value.
        return secrets.compare_digest(
            supplied[0].encode("utf-8"),
            self.server.capability.encode("ascii"),
        )

    def _parsed_target(self) -> SplitResult | None:
        """Accept only origin-form request targets used by a local browser."""

        try:
            parsed = urlsplit(self.path)
        except ValueError:
            return None
        if (
            parsed.scheme
            or parsed.netloc
            or parsed.fragment
            or not parsed.path.startswith("/")
        ):
            return None
        return parsed

    def _read_json(self, allowed_keys: frozenset[str]) -> dict[str, Any] | None:
        if not self._authorized_api(origin_required=True):
            self.close_connection = True
            self._error(HTTPStatus.FORBIDDEN, "The request is not from this local client.")
            return None
        if self._header_values("Transfer-Encoding"):
            self.close_connection = True
            self._error(HTTPStatus.BAD_REQUEST, "Streaming request bodies are not accepted.")
            return None
        content_types = self._header_values("Content-Type")
        if len(content_types) != 1:
            self.close_connection = True
            self._error(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "Content-Type must be application/json.",
            )
            return None
        media_type = content_types[0].split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self.close_connection = True
            self._error(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "Content-Type must be application/json.",
            )
            return None
        content_lengths = self._header_values("Content-Length")
        if (
            len(content_lengths) != 1
            or not content_lengths[0].isascii()
            or not content_lengths[0].isdigit()
        ):
            self.close_connection = True
            self._error(HTTPStatus.LENGTH_REQUIRED, "A valid Content-Length is required.")
            return None
        try:
            length = int(content_lengths[0])
        except ValueError:
            self.close_connection = True
            self._error(HTTPStatus.LENGTH_REQUIRED, "A valid Content-Length is required.")
            return None
        if length <= 0 or length > MAX_REQUEST_BYTES:
            self.close_connection = True
            status = (
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE
                if length > MAX_REQUEST_BYTES
                else HTTPStatus.BAD_REQUEST
            )
            self._error(status, "The JSON request size is outside the local limit.")
            return None
        body = self.rfile.read(length)
        if len(body) != length:
            self.close_connection = True
            self._error(HTTPStatus.BAD_REQUEST, "The JSON request ended early.")
            return None
        try:
            value = json.loads(
                body.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_nonstandard_json_constant,
            )
            self._validate_json_depth(value)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
            self._error(HTTPStatus.BAD_REQUEST, "The request is not valid UTF-8 JSON.")
            return None
        if not isinstance(value, dict):
            self._error(HTTPStatus.BAD_REQUEST, "The JSON request must be an object.")
            return None
        unknown = set(value) - allowed_keys
        if unknown:
            self._error(HTTPStatus.BAD_REQUEST, "The JSON request contains unknown fields.")
            return None
        return value

    @staticmethod
    def _validate_json_depth(value: object, maximum: int = 64) -> None:
        """Reject deeply nested input without recursively traversing it."""

        pending: list[tuple[object, int]] = [(value, 1)]
        while pending:
            current, depth = pending.pop()
            if depth > maximum:
                raise ValueError("JSON nesting limit exceeded")
            if isinstance(current, dict):
                pending.extend((item, depth + 1) for item in current.values())
            elif isinstance(current, list):
                pending.extend((item, depth + 1) for item in current)

    @staticmethod
    def _required_text(value: dict[str, Any], field: str) -> str:
        item = value.get(field)
        if not isinstance(item, str):
            raise ValidationError(f"{field} must be text")
        return item

    def _static(self, path: str, *, include_body: bool) -> None:
        filename = STATIC_FILES.get(path)
        if filename is None:
            self._error(HTTPStatus.NOT_FOUND, "That local page does not exist.")
            return
        target = self.server.web_root / filename
        try:
            payload = target.read_bytes()
        except OSError:
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "A bundled client asset is unavailable.")
            return
        media_type = STATIC_CONTENT_TYPES[filename]
        self._send_bytes(HTTPStatus.OK, media_type, payload, include_body=include_body)

    def _session_script(self, *, include_body: bool) -> None:
        capability = json.dumps(self.server.capability, ensure_ascii=True)
        payload = f'"use strict";\nwindow.WOBBEGONG_SESSION = {capability};\n'.encode(
            "ascii"
        )
        self._send_bytes(
            HTTPStatus.OK,
            "application/javascript; charset=utf-8",
            payload,
            include_body=include_body,
        )

    def _query(self, query: str) -> dict[str, str]:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=False)
        output: dict[str, str] = {}
        for key, value in pairs:
            if key in output:
                raise ValidationError("duplicate query parameter")
            output[key] = value
        return output

    def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = self._parsed_target()
        if parsed is None:
            self._error(HTTPStatus.BAD_REQUEST, "The request target is invalid.")
            return
        if parsed.query:
            self._error(HTTPStatus.BAD_REQUEST, "Static asset queries are not accepted.")
            return
        if parsed.path == SESSION_SCRIPT_PATH:
            if not self._same_origin_browser_context(origin_required=False):
                self._error(HTTPStatus.FORBIDDEN, "The session bootstrap is local only.")
                return
            self._session_script(include_body=False)
        else:
            if not self._public_request_allowed():
                self._error(HTTPStatus.FORBIDDEN, "The request is not from this local client.")
                return
            if parsed.path.startswith("/api/"):
                if not self._authorized_api(origin_required=False):
                    self._error(
                        HTTPStatus.FORBIDDEN,
                        "The request is not from this local client.",
                    )
                    return
                self._error(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "Local data routes do not accept HEAD requests.",
                )
                return
            self._static(parsed.path, include_body=False)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = self._parsed_target()
        if parsed is None:
            self._error(HTTPStatus.BAD_REQUEST, "The request target is invalid.")
            return
        if parsed.path == SESSION_SCRIPT_PATH:
            if parsed.query or not self._same_origin_browser_context(origin_required=False):
                self._error(HTTPStatus.FORBIDDEN, "The session bootstrap is local only.")
                return
            self._session_script(include_body=True)
            return
        if parsed.path.startswith("/api/") and not self._authorized_api(
            origin_required=False
        ):
            self._error(HTTPStatus.FORBIDDEN, "The request is not from this local client.")
            return
        if parsed.path == "/api/snapshot":
            if parsed.query:
                self._error(HTTPStatus.BAD_REQUEST, "The snapshot route accepts no query.")
                return
            with self.server.store_lock:
                self._send_json(HTTPStatus.OK, self.server.store.snapshot())
            return
        if parsed.path == "/api/search":
            try:
                query = self._query(parsed.query)
                if set(query) - {"q", "channel_id"}:
                    raise ValidationError("unknown search parameter")
                search_text = query.get("q", "")
                channel_id = query.get("channel_id") or None
                with self.server.store_lock:
                    results = self.server.store.search(
                        search_text,
                        channel_id=channel_id,
                        limit=MAX_SEARCH_RESULTS,
                    )
                self._send_json(HTTPStatus.OK, {"results": results})
            except LocalClientError as error:
                self._model_error(error)
            return
        if parsed.path.startswith("/api/"):
            self._error(HTTPStatus.NOT_FOUND, "That local data route does not exist.")
            return
        if parsed.query:
            self._error(HTTPStatus.BAD_REQUEST, "Static asset queries are not accepted.")
            return
        if not self._public_request_allowed():
            self._error(HTTPStatus.FORBIDDEN, "The request is not from this local client.")
            return
        self._static(parsed.path, include_body=True)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = self._parsed_target()
        if parsed is None:
            self.close_connection = True
            self._error(HTTPStatus.BAD_REQUEST, "The request target is invalid.")
            return
        if not self._authorized_api(origin_required=True):
            self.close_connection = True
            self._error(HTTPStatus.FORBIDDEN, "The request is not from this local client.")
            return
        if parsed.query or parsed.path not in self._JSON_ROUTES:
            self.close_connection = True
            self._error(HTTPStatus.NOT_FOUND, "That local mutation route does not exist.")
            return
        allowed = {
            "/api/select-channel": frozenset({"channel_id"}),
            "/api/messages": frozenset({"channel_id", "body", "reply_to", "thread_id"}),
            "/api/reactions": frozenset({"message_id", "emoji"}),
            "/api/threads": frozenset({"message_id", "title"}),
            "/api/channels": frozenset({"community_id", "name", "kind", "category", "topic"}),
        }[parsed.path]
        request = self._read_json(allowed)
        if request is None:
            return
        try:
            with self.server.store_lock:
                self._mutate(parsed.path, request)
                snapshot = self.server.store.snapshot()
            self._send_json(HTTPStatus.OK, snapshot)
        except LocalClientError as error:
            self._model_error(error)

    def _mutate(self, path: str, request: dict[str, Any]) -> None:
        profile = self.server.store.snapshot()["profile"]
        member_id = profile.get("member_id") or profile.get("id")
        if not isinstance(member_id, str):
            raise StateError("the local profile has no usable member identifier")
        if path == "/api/select-channel":
            channel_id = self._required_text(request, "channel_id")
            self.server.store.select_channel(channel_id)
            self.server.store.mark_read(channel_id)
        elif path == "/api/messages":
            self.server.store.send_message(
                self._required_text(request, "channel_id"),
                member_id,
                self._required_text(request, "body"),
                reply_to=request.get("reply_to"),
                thread_id=request.get("thread_id"),
            )
        elif path == "/api/reactions":
            self.server.store.react(
                self._required_text(request, "message_id"),
                member_id,
                self._required_text(request, "emoji"),
            )
        elif path == "/api/threads":
            self.server.store.create_thread(
                self._required_text(request, "message_id"),
                self._required_text(request, "title"),
            )
        elif path == "/api/channels":
            self.server.store.create_channel(
                self._required_text(request, "community_id"),
                self._required_text(request, "name"),
                kind=request.get("kind", "text"),
                category=request.get("category", "TEXT CHANNELS"),
                topic=request.get("topic", ""),
                confidentiality="Local plaintext prototype",
                route="This device only",
            )

    def _model_error(self, error: LocalClientError) -> None:
        if isinstance(error, NotFoundError):
            status = HTTPStatus.NOT_FOUND
        elif isinstance(error, ConflictError):
            status = HTTPStatus.CONFLICT
        elif isinstance(error, LimitError):
            status = HTTPStatus.REQUEST_ENTITY_TOO_LARGE
        elif isinstance(error, (ValidationError,)):
            status = HTTPStatus.BAD_REQUEST
        else:
            status = HTTPStatus.INTERNAL_SERVER_ERROR
        self._error(status, str(error))


def _parse_port(value: str) -> int:
    try:
        parsed = int(value, 10)
    except ValueError as error:
        raise argparse.ArgumentTypeError("port must be an integer") from error
    if not 0 <= parsed <= 65_535:
        raise argparse.ArgumentTypeError("port must be between 0 and 65535")
    return parsed


def main(arguments: list[str] | None = None) -> int:
    """Run the loopback client until interrupted."""

    parser = argparse.ArgumentParser(
        description="Run the local-first Wobbegong community client.",
    )
    parser.add_argument(
        "--port",
        type=_parse_port,
        default=8765,
        help="loopback port; use 0 to select an available port (default: 8765)",
    )
    parser.add_argument(
        "--state",
        type=Path,
        default=None,
        help="durable local JSON state path",
    )
    parsed = parser.parse_args(arguments)
    try:
        selected_state = parsed.state if parsed.state is not None else _default_state_path()
        expanded_state = Path(os.fspath(selected_state)).expanduser()
        # Make relative CLI paths deterministic without resolving the final
        # component: the store must see and reject a final symlink itself.
        state_path = Path(os.path.abspath(os.fspath(expanded_state)))
        if state_path.exists():
            store = LocalClientStore(state_path)
        else:
            store = LocalClientStore.create_demo(state_path)
        state_path = store.path
        server = LocalClientHttpServer(("127.0.0.1", parsed.port), store, _web_root())
    except (LocalClientError, OSError, RuntimeError, ValueError) as error:
        print(f"Wobbegong Local could not start: {error}", file=sys.stderr)
        return 1
    host, port = server.server_address
    print(f"Wobbegong Local is ready at http://{host}:{port}/", flush=True)
    print(f"Local state: {state_path}", flush=True)
    print("No E2EE or remote delivery is active; do not enter sensitive content.", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\nStopping Wobbegong Local.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
