"""Cross-platform contract for the local Wobbegong source client.

These tests use only the Python standard library.  Platform-specific behavior
is selected through explicit inputs or mocked OS adapters; the suite never
opens or binds a network socket.

Run from the repository root with::

    python3 -m unittest discover \
        -s clients/wobbegong-local/tests \
        -t clients/wobbegong-local -v
"""

from __future__ import annotations

import contextlib
import errno
import io
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from http import HTTPStatus
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import SimpleNamespace
from unittest import mock


CLIENT_ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = CLIENT_ROOT / "wobbegong_local"
WEB_ROOT = CLIENT_ROOT / "web"
POSIX_LAUNCHER = CLIENT_ROOT / "wobbegong-local"
WINDOWS_LAUNCHER = CLIENT_ROOT / "wobbegong-local.cmd"

if str(CLIENT_ROOT) not in sys.path:
    sys.path.insert(0, str(CLIENT_ROOT))

from wobbegong_local import server as server_module  # noqa: E402
from wobbegong_local import store as store_module  # noqa: E402
from wobbegong_local.models import StateError  # noqa: E402
from wobbegong_local.server import (  # noqa: E402
    LocalClientHttpServer,
    LocalClientRequestHandler,
    _default_state_path,
)
from wobbegong_local.store import LocalClientStore  # noqa: E402


class RecordingWindowsLock:
    LK_LOCK = 11
    LK_RLCK = 12
    LK_UNLCK = 13

    def __init__(self) -> None:
        self.calls: list[tuple[int, int, int]] = []

    def locking(self, descriptor: int, operation: int, length: int) -> None:
        self.calls.append((descriptor, operation, length))


class RecordingPosixLock:
    LOCK_EX = 21
    LOCK_SH = 22
    LOCK_UN = 23

    def __init__(self) -> None:
        self.calls: list[tuple[int, int]] = []

    def flock(self, descriptor: int, operation: int) -> None:
        self.calls.append((descriptor, operation))


class MemoryAssetHandler(LocalClientRequestHandler):
    """Exercise static response behavior without BaseHTTPRequestHandler I/O."""

    def __init__(self, web_root: Path = WEB_ROOT) -> None:
        self.server = SimpleNamespace(web_root=web_root)
        self.command = "GET"
        self.wfile = io.BytesIO()
        self.response_status: HTTPStatus | None = None
        self.response_headers: dict[str, str] = {}

    def send_response(self, code: int, message: str | None = None) -> None:
        del message
        self.response_status = HTTPStatus(code)

    def send_header(self, keyword: str, value: str) -> None:
        self.response_headers[keyword] = value

    def end_headers(self) -> None:
        return


class DefaultPathPortabilityTests(unittest.TestCase):
    def test_linux_uses_absolute_xdg_state_home(self) -> None:
        environment = {"XDG_STATE_HOME": "/srv/alice-state"}
        original = dict(environment)
        actual = _default_state_path(
            platform="linux",
            environ=environment,
            home="/home/alice",
        )
        self.assertIsInstance(actual, PurePosixPath)
        self.assertEqual(
            actual,
            PurePosixPath("/srv/alice-state/wobbegong/local-client.json"),
        )
        self.assertEqual(environment, original, "path selection mutated its input")

    def test_linux_rejects_relative_or_nul_xdg_roots(self) -> None:
        fallback = PurePosixPath(
            "/home/alice/.local/state/wobbegong/local-client.json"
        )
        for value in ["relative/state", "bad\0state", ""]:
            with self.subTest(value=repr(value)):
                self.assertEqual(
                    _default_state_path(
                        platform="linux",
                        environ={"XDG_STATE_HOME": value},
                        home="/home/alice",
                    ),
                    fallback,
                )

    def test_macos_uses_application_support_and_ignores_xdg(self) -> None:
        actual = _default_state_path(
            platform="darwin",
            environ={"XDG_STATE_HOME": "/should/not/win"},
            home="/Users/alice",
        )
        self.assertIsInstance(actual, PurePosixPath)
        self.assertEqual(
            actual,
            PurePosixPath(
                "/Users/alice/Library/Application Support/Wobbegong/local-client.json"
            ),
        )

    def test_windows_uses_absolute_local_app_data_as_a_pure_windows_path(self) -> None:
        actual = _default_state_path(
            platform="win32",
            environ={"LOCALAPPDATA": r"C:\Users\Alice\AppData\Local"},
            home=r"C:\Users\Alice",
        )
        self.assertIsInstance(actual, PureWindowsPath)
        self.assertEqual(
            actual,
            PureWindowsPath(
                r"C:\Users\Alice\AppData\Local\Wobbegong\local-client.json"
            ),
        )

    def test_windows_relative_local_app_data_falls_back_under_home(self) -> None:
        expected = PureWindowsPath(
            r"C:\Users\Alice\AppData\Local\Wobbegong\local-client.json"
        )
        for value in ["relative\\Local", "bad\0root", ""]:
            with self.subTest(value=repr(value)):
                self.assertEqual(
                    _default_state_path(
                        platform="win32",
                        environ={"LOCALAPPDATA": value},
                        home=r"C:\Users\Alice",
                    ),
                    expected,
                )

    def test_all_platforms_reject_a_relative_home_fallback(self) -> None:
        for platform in ["linux", "darwin", "win32"]:
            with self.subTest(platform=platform), self.assertRaises(ValueError):
                _default_state_path(
                    platform=platform,
                    environ={},
                    home="relative-home",
                )


class LauncherPortabilityTests(unittest.TestCase):
    def test_module_entrypoint_delegates_without_constructing_a_server(self) -> None:
        with mock.patch.object(server_module, "main", return_value=37) as delegated:
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_module("wobbegong_local", run_name="__main__", alter_sys=True)
        self.assertEqual(stopped.exception.code, 37)
        delegated.assert_called_once_with()

    def test_module_help_does_not_resolve_state_or_construct_a_socket(self) -> None:
        output = io.StringIO()
        with (
            mock.patch.object(
                server_module,
                "_default_state_path",
                side_effect=AssertionError("help must not resolve user state"),
            ) as state_path,
            mock.patch.object(
                server_module,
                "LocalClientHttpServer",
                side_effect=AssertionError("help must not construct a server"),
            ) as server,
            contextlib.redirect_stdout(output),
            self.assertRaises(SystemExit) as stopped,
        ):
            server_module.main(["--help"])
        self.assertEqual(stopped.exception.code, 0)
        self.assertIn("--state", output.getvalue())
        state_path.assert_not_called()
        server.assert_not_called()

    def test_python_module_invocation_works_from_client_root(self) -> None:
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-m", "wobbegong_local", "--help"],
            cwd=CLIENT_ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--port", result.stdout)
        self.assertIn("--state", result.stdout)

    def test_posix_wrapper_self_isolates_and_forwards_arguments(self) -> None:
        self.assertTrue(POSIX_LAUNCHER.is_file())
        source = POSIX_LAUNCHER.read_text(encoding="utf-8")
        self.assertEqual(source.splitlines()[0], "#!/usr/bin/env python3")
        self.assertIn("sys.executable", source)
        self.assertIn('"-I"', source)
        self.assertIn("sys.argv[1:]", source)
        self.assertIn("wobbegong_local.server", source)
        self.assertIn("sys.version_info < (3, 10)", source)
        if os.name != "nt":
            self.assertTrue(
                POSIX_LAUNCHER.stat().st_mode & stat.S_IXUSR,
                "POSIX launcher is not owner-executable",
            )

    def test_windows_wrapper_quotes_its_location_and_forwards_arguments(self) -> None:
        self.assertTrue(WINDOWS_LAUNCHER.is_file())
        source = WINDOWS_LAUNCHER.read_text(encoding="utf-8")
        folded = source.casefold()
        self.assertIn("%~dp0", folded)
        self.assertIn("%*", source)
        self.assertIn(" -i ", folded)
        self.assertIn("exit /b", folded)
        self.assertIn("(3, 10)", source)
        self.assertRegex(folded, r"(?:py -3|python3|python) ")
        self.assertNotIn("start ", folded, "wrapper must not detach the server")


class ServerPortabilityTests(unittest.TestCase):
    def test_static_content_types_do_not_depend_on_the_os_mime_registry(self) -> None:
        expected = {
            "/": "text/html; charset=utf-8",
            "/index.html": "text/html; charset=utf-8",
            "/styles.css": "text/css; charset=utf-8",
            "/app.js": "application/javascript; charset=utf-8",
            "/demo-state.js": "application/javascript; charset=utf-8",
        }
        # Patch the stdlib registry even though the implementation should not
        # consult it.  This reproduces Windows registry-dependent MIME drift.
        with mock.patch("mimetypes.guess_type", return_value=(None, None)):
            for route, content_type in expected.items():
                with self.subTest(route=route):
                    handler = MemoryAssetHandler()
                    handler._static(route, include_body=True)
                    self.assertEqual(handler.response_status, HTTPStatus.OK)
                    self.assertEqual(
                        handler.response_headers.get("Content-Type"), content_type
                    )
                    self.assertTrue(handler.wfile.getvalue())

    def test_server_constructor_accepts_only_numeric_ipv4_loopback_without_binding(self) -> None:
        fake_store = object()
        with mock.patch.object(
            server_module.ThreadingHTTPServer,
            "__init__",
            return_value=None,
        ) as base_init:
            created = LocalClientHttpServer(
                ("127.0.0.1", 0),
                fake_store,  # type: ignore[arg-type]
                WEB_ROOT,
            )
        base_init.assert_called_once_with(
            ("127.0.0.1", 0), LocalClientRequestHandler
        )
        self.assertIs(created.store, fake_store)
        self.assertTrue(created.capability)

        for host in ["", "0.0.0.0", "localhost", "::1", "127.0.0.2"]:
            with self.subTest(host=host):
                with mock.patch.object(
                    server_module.ThreadingHTTPServer,
                    "__init__",
                    side_effect=AssertionError("socket setup must not run"),
                ) as forbidden:
                    with self.assertRaises(ValueError):
                        LocalClientHttpServer(
                            (host, 8765),
                            fake_store,  # type: ignore[arg-type]
                            WEB_ROOT,
                        )
                forbidden.assert_not_called()

    def test_windows_exclusive_bind_option_is_feature_detected_without_a_socket(self) -> None:
        fake_socket = mock.Mock()
        instance = LocalClientHttpServer.__new__(LocalClientHttpServer)
        instance.socket = fake_socket
        simulated_socket_module = SimpleNamespace(
            SOL_SOCKET=101,
            SO_EXCLUSIVEADDRUSE=202,
        )
        with (
            mock.patch.object(server_module, "socket", simulated_socket_module),
            mock.patch.object(
                server_module.ThreadingHTTPServer, "server_bind"
            ) as base_bind,
        ):
            instance.server_bind()
        fake_socket.setsockopt.assert_called_once_with(101, 202, 1)
        base_bind.assert_called_once_with()

    def test_posix_bind_path_does_not_require_windows_socket_options(self) -> None:
        fake_socket = mock.Mock()
        instance = LocalClientHttpServer.__new__(LocalClientHttpServer)
        instance.socket = fake_socket
        simulated_socket_module = SimpleNamespace(SOL_SOCKET=101)
        with (
            mock.patch.object(server_module, "socket", simulated_socket_module),
            mock.patch.object(
                server_module.ThreadingHTTPServer, "server_bind"
            ) as base_bind,
        ):
            instance.server_bind()
        fake_socket.setsockopt.assert_not_called()
        base_bind.assert_called_once_with()

    def test_main_lifecycle_closes_server_after_keyboard_interrupt_without_socket(self) -> None:
        fake_server = SimpleNamespace(
            server_address=("127.0.0.1", 43123),
            serve_forever=mock.Mock(side_effect=KeyboardInterrupt),
            server_close=mock.Mock(),
        )
        with tempfile.TemporaryDirectory(prefix="wobbegong-portable-main-") as root:
            state_path = Path(root) / "state.json"
            fake_store = SimpleNamespace(path=state_path.resolve(strict=False))
            stdout = io.StringIO()
            with (
                mock.patch.object(
                    server_module.LocalClientStore,
                    "create_demo",
                    return_value=fake_store,
                ) as create_demo,
                mock.patch.object(
                    server_module,
                    "LocalClientHttpServer",
                    return_value=fake_server,
                ) as server_type,
                contextlib.redirect_stdout(stdout),
            ):
                result = server_module.main(
                    ["--state", os.fspath(state_path), "--port", "0"]
                )
        self.assertEqual(result, 0)
        create_demo.assert_called_once_with(
            Path(os.path.abspath(os.fspath(state_path)))
        )
        address, selected_store, web_root = server_type.call_args.args
        self.assertEqual(address, ("127.0.0.1", 0))
        self.assertIs(selected_store, fake_store)
        self.assertEqual(web_root, WEB_ROOT)
        fake_server.serve_forever.assert_called_once_with(poll_interval=0.2)
        fake_server.server_close.assert_called_once_with()
        self.assertIn("http://127.0.0.1:43123/", stdout.getvalue())


class StoreImportPortabilityTests(unittest.TestCase):
    def test_package_import_does_not_eagerly_require_native_lock_modules(self) -> None:
        # A clean isolated interpreter avoids a false pass from this process's
        # already-imported fcntl module.  Both native backends are blocked: an
        # import-only operation should need neither one.
        program = f"""
import builtins
import sys
sys.path.insert(0, {str(CLIENT_ROOT)!r})
real_import = builtins.__import__
def guarded(name, *args, **kwargs):
    if name.split('.', 1)[0] in {{'fcntl', 'msvcrt'}}:
        raise ModuleNotFoundError(name)
    return real_import(name, *args, **kwargs)
builtins.__import__ = guarded
import wobbegong_local.store
"""
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-I", "-c", program],
            cwd=CLIENT_ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_default_filesystem_adapter_matches_the_running_os(self) -> None:
        self.assertEqual(store_module._FILESYSTEM.is_windows, os.name == "nt")


class StoreAdapterPortabilityTests(unittest.TestCase):
    def test_simulated_windows_lock_has_a_byte_and_unlocks_both_modes(self) -> None:
        backend = RecordingWindowsLock()
        filesystem = store_module._PlatformFileSystem(
            windows=True,
            lock_backend=backend,
        )
        with tempfile.TemporaryDirectory(prefix="wobbegong-win-lock-") as root:
            lock_path = Path(root) / "state.lock"
            with filesystem.locked_file(lock_path, exclusive=True):
                self.assertEqual(lock_path.read_bytes(), b"\0")
            with filesystem.locked_file(lock_path, exclusive=False):
                self.assertEqual(lock_path.read_bytes(), b"\0")

        operations = [operation for _descriptor, operation, length in backend.calls]
        self.assertEqual(
            operations,
            [backend.LK_LOCK, backend.LK_UNLCK, backend.LK_RLCK, backend.LK_UNLCK],
        )
        self.assertTrue(all(length == 1 for _, _, length in backend.calls))

    @unittest.skipIf(os.name == "nt", "POSIX permission bits require a POSIX host")
    def test_simulated_posix_lock_uses_flock_and_always_unlocks(self) -> None:
        backend = RecordingPosixLock()
        filesystem = store_module._PlatformFileSystem(
            windows=False,
            lock_backend=backend,
        )
        with tempfile.TemporaryDirectory(prefix="wobbegong-posix-lock-") as root:
            lock_path = Path(root) / "state.lock"
            with filesystem.locked_file(lock_path, exclusive=True):
                self.assertTrue(lock_path.is_file())
        operations = [operation for _descriptor, operation in backend.calls]
        self.assertEqual(operations, [backend.LOCK_EX, backend.LOCK_UN])

    def test_simulated_windows_store_round_trip_uses_portable_adapter(self) -> None:
        backend = RecordingWindowsLock()
        filesystem = store_module._PlatformFileSystem(
            windows=True,
            lock_backend=backend,
        )
        with tempfile.TemporaryDirectory(prefix="wobbegong-win-store-") as root:
            state_path = Path(root) / "state.json"
            with mock.patch.object(store_module, "_FILESYSTEM", filesystem):
                store = LocalClientStore.create_demo(state_path)
                created = store.send_message(
                    "channel-general",
                    "member-you",
                    "Simulated Windows persistence",
                )
                reloaded = LocalClientStore(state_path)
                retained = next(
                    message
                    for message in reloaded.snapshot()["messages"]
                    if message["id"] == created["id"]
                )
            self.assertEqual(retained["body"], "Simulated Windows persistence")
            self.assertEqual(
                (Path(root) / ".state.json.lock").read_bytes(),
                b"\0",
            )
        self.assertIn(backend.LK_LOCK, [call[1] for call in backend.calls])
        self.assertIn(backend.LK_UNLCK, [call[1] for call in backend.calls])

    def test_windows_reparse_metadata_is_rejected_as_a_link(self) -> None:
        filesystem = store_module._PlatformFileSystem(
            windows=True,
            lock_backend=RecordingWindowsLock(),
        )
        metadata = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_file_attributes=getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400),
        )
        self.assertTrue(filesystem._is_link(metadata))
        with self.assertRaises(StateError):
            filesystem._check_regular_file(metadata, check_permissions=True)

    def test_windows_rename_fallback_is_narrow_and_directory_sync_is_noop(self) -> None:
        filesystem = store_module._PlatformFileSystem(
            windows=True,
            lock_backend=RecordingWindowsLock(),
        )
        temporary = Path("temporary.json")
        destination = Path("destination.json")
        unsupported = OSError(errno.ENOTSUP, "hard links unavailable")
        with (
            mock.patch.object(store_module.os, "link", side_effect=unsupported),
            mock.patch.object(store_module.os, "rename") as rename,
        ):
            filesystem.install_complete_file(
                temporary,
                destination,
                exclusive=True,
            )
        rename.assert_called_once_with(temporary, destination)

        with mock.patch.object(
            store_module.os,
            "open",
            side_effect=AssertionError("Windows directory sync must be a no-op"),
        ) as open_file:
            filesystem.sync_directory(Path("unused"))
        open_file.assert_not_called()

        with (
            mock.patch.object(
                store_module.os,
                "link",
                side_effect=OSError(errno.EACCES, "denied"),
            ),
            mock.patch.object(store_module.os, "rename") as forbidden_rename,
            self.assertRaises(OSError),
        ):
            filesystem.install_complete_file(
                temporary,
                destination,
                exclusive=True,
            )
        forbidden_rename.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=0)
