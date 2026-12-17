"""Adversarial contracts for discovery, update staging, and supervision."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

CLIENT_ROOT = Path(__file__).resolve().parents[1]
if str(CLIENT_ROOT) not in sys.path:
    sys.path.insert(0, str(CLIENT_ROOT))

from wobbegong_local import headless, supervisor, updater  # noqa: E402


class _FakeServer:
    """Socket-free server seam used by lifecycle tests."""

    instances: list[_FakeServer] = []

    def __init__(self, address: tuple[str, int], store: object, web_root: Path) -> None:
        if address[0] != "127.0.0.1":
            raise AssertionError("non-loopback bind requested")
        self.server_address = (address[0], address[1] or 43_123)
        self.store = store
        self.web_root = web_root
        self.closed = False
        self.shutdown_called = False
        type(self).instances.append(self)

    def serve_forever(self, poll_interval: float) -> None:
        if poll_interval <= 0:
            raise AssertionError("invalid poll interval")

    def shutdown(self) -> None:
        self.shutdown_called = True

    def server_close(self) -> None:
        self.closed = True


class HeadlessDiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        _FakeServer.instances.clear()

    def test_platform_default_discovery_paths_follow_state_roots(self) -> None:
        self.assertEqual(
            str(
                headless.default_discovery_path(
                    platform="linux",
                    environ={"XDG_STATE_HOME": "/state"},
                    home="/home/alice",
                )
            ),
            "/state/wobbegong/headless.json",
        )
        self.assertEqual(
            str(
                headless.default_discovery_path(
                    platform="darwin", environ={}, home="/Users/alice"
                )
            ),
            "/Users/alice/Library/Application Support/Wobbegong/headless.json",
        )
        windows = headless.default_discovery_path(
            platform="win32",
            environ={"LOCALAPPDATA": "C:\\Users\\Alice\\AppData\\Local"},
            home="C:\\Users\\Alice",
        )
        self.assertEqual(windows.name, "headless.json")

    def test_registry_publishes_only_six_bounded_nonsecret_fields(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-headless-") as raw:
            path = Path(raw) / "descriptor.json"
            owner = headless.DiscoveryRegistry(
                path,
                clock=lambda: 1_700_000_000,
                pid=lambda: 1234,
            )
            owner.acquire()
            try:
                descriptor = owner.publish(host="127.0.0.1", port=8765)
                self.assertEqual(
                    headless.DiscoveryRegistry(path).discover(), descriptor
                )
                value = json.loads(path.read_text(encoding="ascii"))
                self.assertEqual(
                    set(value),
                    {
                        "schema",
                        "host",
                        "port",
                        "pid",
                        "started_at",
                        "instance_id",
                    },
                )
                self.assertTrue(
                    {
                        "session",
                        "capability",
                        "message",
                        "state_path",
                        "token",
                        "query",
                        "content_key",
                    }.isdisjoint(value)
                )
                self.assertNotIn("?", json.dumps(value))
                self.assertLessEqual(path.stat().st_size, headless.MAX_DESCRIPTOR_BYTES)
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            finally:
                owner.release()
            self.assertFalse(path.exists())

    def test_os_lease_is_authority_and_stale_pid_is_not(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-headless-") as raw:
            path = Path(raw) / "descriptor.json"
            owner = headless.DiscoveryRegistry(path)
            owner.acquire()
            with self.assertRaises(headless.HeadlessAlreadyRunningError):
                headless.DiscoveryRegistry(path).acquire()
            # No descriptor is published yet; a live lease is not mistaken for
            # a dead instance merely because there is no PID record.
            self.assertIsNone(headless.DiscoveryRegistry(path).discover())
            owner.release()

            stale = {
                "schema": headless.DISCOVERY_SCHEMA,
                "host": "127.0.0.1",
                "port": 8765,
                "pid": 999_999_999,
                "started_at": 1,
                "instance_id": "stale-instance",
            }
            path.write_text(json.dumps(stale), encoding="ascii")
            if os.name != "nt":
                path.chmod(0o600)
            self.assertIsNone(headless.DiscoveryRegistry(path).discover())
            self.assertFalse(path.exists())

    def test_malformed_live_descriptor_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-headless-") as raw:
            path = Path(raw) / "descriptor.json"
            owner = headless.DiscoveryRegistry(path)
            owner.acquire()
            try:
                owner.publish(host="127.0.0.1", port=8765)
                path.write_text(
                    '{"schema":"wrong","host":"0.0.0.0"}',
                    encoding="ascii",
                )
                if os.name != "nt":
                    path.chmod(0o600)
                with self.assertRaises(headless.HeadlessError):
                    headless.DiscoveryRegistry(path).discover()
            finally:
                with self.assertRaises(headless.HeadlessError):
                    owner.release()
            replacement = headless.DiscoveryRegistry(path)
            replacement.acquire()
            replacement.release()

    def test_every_state_discovery_artifact_collision_is_rejected_prewrite(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-headless-") as raw:
            root = Path(raw)
            cases = (
                (root / "same.json", root / "same.json"),
                (root / "headless.json.lock", root / "headless.json"),
                (root / "state.json", root / ".state.json.lock"),
                (root / "state.json", root / ".state.json"),
                (root / "STATE.json", root / "state.json"),
            )
            for state_path, discovery_path in cases:
                with self.subTest(state=state_path.name, discovery=discovery_path.name):
                    before = set(root.iterdir())
                    instance = headless.HeadlessInstance(
                        headless.HeadlessConfig(
                            state_path=state_path,
                            discovery_path=discovery_path,
                        ),
                        server_factory=_FakeServer,
                    )
                    with self.assertRaises(headless.HeadlessError):
                        instance.start()
                    self.assertEqual(set(root.iterdir()), before)

    def test_state_symlink_cannot_delete_its_discovery_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-headless-") as raw:
            root = Path(raw)
            target = root / "headless.json"
            target.write_text("important-state-sentinel", encoding="ascii")
            if os.name != "nt":
                target.chmod(0o600)
            alias = root / "state.json"
            try:
                alias.symlink_to(target)
            except OSError:
                self.skipTest("symlink creation is unavailable")
            instance = headless.HeadlessInstance(
                headless.HeadlessConfig(
                    state_path=alias,
                    discovery_path=target,
                ),
                server_factory=_FakeServer,
            )
            with self.assertRaises(headless.HeadlessError):
                instance.start()
            self.assertEqual(target.read_text(encoding="ascii"), "important-state-sentinel")

    def test_fake_server_lifecycle_publishes_after_bind_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-headless-") as raw:
            root = Path(raw)
            config = headless.HeadlessConfig(
                state_path=root / "state.json",
                discovery_path=root / "headless.json",
                port=0,
            )
            instance = headless.HeadlessInstance(config, server_factory=_FakeServer)
            descriptor = instance.start()
            self.assertEqual(descriptor.port, 43_123)
            self.assertTrue((root / "state.json").exists())
            self.assertTrue((root / "headless.json").exists())
            instance.serve_forever()
            instance.close()
            self.assertTrue(_FakeServer.instances[-1].closed)
            self.assertFalse((root / "headless.json").exists())


class _Response:
    def __init__(
        self,
        status: int,
        body: bytes = b"",
        headers: Any | None = None,
    ) -> None:
        self.status = status
        self.headers = {} if headers is None else headers
        self._body = body
        self._offset = 0
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            size = len(self._body) - self._offset
        value = self._body[self._offset : self._offset + size]
        self._offset += len(value)
        return value

    def close(self) -> None:
        self.closed = True


class _ReleaseTransport:
    def __init__(self, *, immutable: bool = True) -> None:
        archive_buffer = io.BytesIO()
        with zipfile.ZipFile(
            archive_buffer, "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            archive.writestr("wobbegong/README.txt", b"opaque update fixture")
        self.archive = archive_buffer.getvalue()
        self.digest = hashlib.sha256(self.archive).hexdigest()
        self.owner = "Alice"
        self.repository = "Wobbegong"
        self.tag = "v0.2.0"
        self.release_id = 7
        self.asset_id = 9
        self.commit = "a" * 40
        self.urls: list[str] = []
        self.release = {
            "immutable": immutable,
            "draft": False,
            "prerelease": False,
            "id": self.release_id,
            "tag_name": self.tag,
            "url": (
                f"https://api.github.com/repos/{self.owner}/{self.repository}/"
                f"releases/{self.release_id}"
            ),
            "html_url": (
                f"https://github.com/{self.owner}/{self.repository}/"
                f"releases/tag/{self.tag}"
            ),
            "assets": [
                {
                    "name": "wobbegong-local.zip",
                    "state": "uploaded",
                    "id": self.asset_id,
                    "size": len(self.archive),
                    "digest": f"sha256:{self.digest}",
                    "url": (
                        f"https://api.github.com/repos/{self.owner}/"
                        f"{self.repository}/releases/assets/{self.asset_id}"
                    ),
                    "browser_download_url": (
                        f"https://github.com/{self.owner}/{self.repository}/"
                        f"releases/download/{self.tag}/wobbegong-local.zip"
                    ),
                }
            ],
        }

    def __call__(self, request: updater.HttpRequest) -> _Response:
        self.urls.append(request.url)
        url = request.url
        if url.endswith("/releases/latest") or url.endswith(
            f"/releases/{self.release_id}"
        ):
            body = json.dumps(self.release, separators=(",", ":")).encode()
            return _Response(
                200,
                body,
                {"Content-Length": str(len(body)), "Content-Type": "application/json"},
            )
        if "/git/ref/tags/" in url:
            body = json.dumps(
                {"object": {"type": "commit", "sha": self.commit}},
                separators=(",", ":"),
            ).encode()
            return _Response(200, body, {"Content-Length": str(len(body))})
        if url.endswith(f"/releases/assets/{self.asset_id}"):
            return _Response(
                302,
                headers={
                    "Location": (
                        "https://release-assets.githubusercontent.com/"
                        "github-production-release-asset/x/y?sig=secret"
                    )
                },
            )
        if url.startswith("https://release-assets.githubusercontent.com/"):
            return _Response(
                200,
                self.archive,
                {
                    "Content-Length": str(len(self.archive)),
                    "Content-Type": "application/octet-stream",
                },
            )
        raise AssertionError(f"unexpected test URL: {url}")


class UpdaterTests(unittest.TestCase):
    def _policy(self, root: Path, transport: _ReleaseTransport) -> updater.UpdatePolicy:
        return updater.UpdatePolicy(
            owner=transport.owner,
            repository=transport.repository,
            asset_name="wobbegong-local.zip",
            current_version="0.1.0",
            state_directory=root / "updates",
        )

    def test_semver_precedence_is_numeric_and_prerelease_aware(self) -> None:
        self.assertGreater(updater.compare_semver("1.10.0", "1.9.9"), 0)
        self.assertLess(updater.compare_semver("1.0.0-rc.1", "1.0.0"), 0)
        self.assertEqual(updater.compare_semver("v1.0.0+one", "1.0.0+two"), 0)
        for invalid in ("latest", "1.01.0", "1.0", "1.0.0-01", "1.0.0\n"):
            with self.subTest(value=invalid):
                with self.assertRaises(updater.UpdateMetadataError):
                    updater.parse_semver(invalid)

    def test_policy_is_explicit_bounded_and_path_redacted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-update-") as raw:
            transport = _ReleaseTransport()
            policy = self._policy(Path(raw), transport)
            self.assertNotIn(raw, repr(policy))
            self.assertFalse(updater.ACTIVATION_AVAILABLE)
            decision = updater.GitHubUpdater(
                policy, transport=transport
            ).activation_status
            self.assertFalse(decision.allowed)
            self.assertIs(
                decision.status, updater.ActivationStatus.DISABLED_UNANCHORED
            )
        with self.assertRaises(updater.UpdatePolicyError):
            updater.UpdatePolicy(
                owner="owner",
                repository="repo",
                asset_name="../client.zip",
                current_version="1.0.0",
                state_directory="relative",
            )

    def test_manual_redirect_boundary_rejects_remote_or_ambiguous_urls(self) -> None:
        for value in (
            "http://api.github.com/repos/a/b",
            "https://api.github.com.evil.invalid/repos/a/b",
            "https://user@api.github.com/repos/a/b",
            "https://api.github.com/repos/a/b?token=x",
            "https://api.github.com:443/repos/a/b",
        ):
            with self.subTest(value=value):
                with self.assertRaises(updater.UpdateNetworkError):
                    updater.validate_github_https_url(value)
        with self.assertRaises(updater.UpdateNetworkError):
            updater.resolve_github_redirect(
                "https://api.github.com/repos/a/b/releases/latest",
                "https://evil.invalid/payload",
            )

    def test_end_to_end_check_signed_redirect_stage_and_exact_retry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-update-") as raw:
            transport = _ReleaseTransport()
            policy = self._policy(Path(raw), transport)
            client = updater.GitHubUpdater(
                policy,
                transport=transport,
                clock_ms=lambda: 1_000,
            )
            result = client.check_for_update(force=True)
            self.assertIs(result.status, updater.UpdateCheckStatus.UPDATE_AVAILABLE)
            self.assertIsNotNone(result.candidate)
            staged = client.download_and_stage(result.candidate)
            self.assertEqual(staged.archive_path.read_bytes(), transport.archive)
            self.assertEqual(client.download_and_stage(result.candidate), staged)
            self.assertNotIn("secret", repr(staged))
            manifest = json.loads(staged.manifest_path.read_text(encoding="ascii"))
            self.assertFalse(manifest["activation_allowed"])
            self.assertNotIn("url", " ".join(manifest).casefold())
            self.assertTrue(
                any("?sig=secret" in value for value in transport.urls)
            )

    def test_mutable_release_and_tampered_existing_stage_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-update-") as raw:
            root = Path(raw)
            mutable_transport = _ReleaseTransport(immutable=False)
            mutable_client = updater.GitHubUpdater(
                self._policy(root, mutable_transport),
                transport=mutable_transport,
                clock_ms=lambda: 1_000,
            )
            with self.assertRaises(updater.UpdateMetadataError):
                mutable_client.check_for_update(force=True)

        with tempfile.TemporaryDirectory(prefix="wobbegong-update-") as raw:
            root = Path(raw)
            transport = _ReleaseTransport()
            client = updater.GitHubUpdater(
                self._policy(root, transport),
                transport=transport,
                clock_ms=lambda: 1_000,
            )
            candidate = client.check_for_update(force=True).candidate
            self.assertIsNotNone(candidate)
            staged = client.download_and_stage(candidate)
            staged.archive_path.write_bytes(b"tampered")
            if os.name != "nt":
                staged.archive_path.chmod(0o600)
            with self.assertRaises(updater.UpdatePolicyError):
                client.download_and_stage(candidate)

    def test_archive_paths_are_portable_and_never_extracted(self) -> None:
        for name in ("../escape", "/absolute", "a\\b", "C:/drive", "a/../b"):
            with self.subTest(name=name):
                with self.assertRaises(updater.UpdateArchiveError):
                    updater.validate_archive_member(name)
        self.assertEqual(
            updater.validate_archive_member("safe/path.txt").as_posix(),
            "safe/path.txt",
        )
        forbidden_names = {
            "activate",
            "apply_update",
            "extract_update",
            "execute_update",
        }
        self.assertTrue(forbidden_names.isdisjoint(dir(updater)))

    def test_cancelled_updater_rejects_before_network_or_state_mutation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-update-") as raw:
            root = Path(raw)
            transport = _ReleaseTransport()
            policy = self._policy(root, transport)
            client = updater.GitHubUpdater(policy, transport=transport)
            client.cancel()
            with self.assertRaises(updater.UpdateCancelledError):
                client.check_for_update(force=True)
            self.assertEqual(transport.urls, [])
            self.assertFalse(Path(policy.state_directory).exists())


class SupervisorTests(unittest.TestCase):
    def test_worker_stages_but_rejects_any_activation_opening(self) -> None:
        candidate = SimpleNamespace(version="2.0.0")

        class FakeUpdater:
            activation_status = SimpleNamespace(
                status=updater.ActivationStatus.DISABLED_UNANCHORED,
                allowed=False,
            )

            def __init__(self) -> None:
                self.staged: list[object] = []

            def check_for_update(self, *, force: bool = False) -> updater.UpdateCheckResult:
                return updater.UpdateCheckResult(
                    updater.UpdateCheckStatus.UPDATE_AVAILABLE,
                    candidate,
                    10_000,
                )

            def download_and_stage(self, value: object) -> object:
                self.staged.append(value)
                return object()

        fake = FakeUpdater()
        output: list[str] = []
        worker = supervisor.AutomaticUpdateWorker(
            fake,
            output=output.append,
            error_output=output.append,
        )
        result = worker.run_once()
        self.assertIsNotNone(result)
        self.assertEqual(fake.staged, [candidate])
        self.assertIn("automatic activation is disabled", output[0])
        worker.start()
        worker.stop(timeout=1)
        with self.assertRaises(RuntimeError):
            worker.start()

    def test_worker_stop_never_silently_leaves_a_live_thread(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        class BlockingUpdater:
            activation_status = SimpleNamespace(
                status=updater.ActivationStatus.DISABLED_UNANCHORED,
                allowed=False,
            )

            def check_for_update(self, *, force: bool = False) -> updater.UpdateCheckResult:
                entered.set()
                release.wait()
                return updater.UpdateCheckResult(
                    updater.UpdateCheckStatus.CURRENT,
                    None,
                    10_000,
                )

            def download_and_stage(self, value: object) -> object:
                raise AssertionError("no candidate should be staged")

        worker = supervisor.AutomaticUpdateWorker(
            BlockingUpdater(),
            output=lambda _message: None,
            error_output=lambda _message: None,
        )
        worker.start()
        self.assertTrue(entered.wait(timeout=1))
        try:
            with self.assertRaises(RuntimeError):
                worker.stop(timeout=0.01)
        finally:
            release.set()
            worker.stop(timeout=1)

    def test_supervisor_reports_worker_shutdown_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-supervisor-") as raw:
            root = Path(raw)
            transport = _ReleaseTransport()
            policy = updater.UpdatePolicy(
                owner=transport.owner,
                repository=transport.repository,
                asset_name="wobbegong-local.zip",
                current_version="0.1.0",
                state_directory=root / "updates",
            )
            config = supervisor.SupervisorConfig(
                headless=headless.HeadlessConfig(
                    state_path=root / "state.json",
                    discovery_path=root / "headless.json",
                ),
                update_policy=policy,
            )
            fake_updater = SimpleNamespace(
                activation_status=SimpleNamespace(
                    status=updater.ActivationStatus.DISABLED_UNANCHORED,
                    allowed=False,
                )
            )
            errors = io.StringIO()
            output = io.StringIO()
            with (
                mock.patch.object(supervisor.AutomaticUpdateWorker, "start"),
                mock.patch.object(
                    supervisor.AutomaticUpdateWorker,
                    "stop",
                    side_effect=RuntimeError("stuck worker"),
                ),
                redirect_stdout(output),
                redirect_stderr(errors),
            ):
                status = supervisor.run_supervised(
                    config,
                    server_factory=_FakeServer,
                    updater_factory=lambda _policy: fake_updater,
                )
            self.assertEqual(status, 1)
            self.assertIn("did not stop cleanly", errors.getvalue())

    def test_supervisor_rejects_update_message_path_overlap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-supervisor-") as raw:
            root = Path(raw)
            policy = updater.UpdatePolicy(
                owner="Alice",
                repository="Wobbegong",
                asset_name="wobbegong-local.zip",
                current_version="0.1.0",
                state_directory=root / "updates",
            )
            config = supervisor.SupervisorConfig(
                headless.HeadlessConfig(
                    state_path=root / "updates" / "state.json",
                    discovery_path=root / "headless.json",
                ),
                policy,
            )
            with self.assertRaises(ValueError):
                supervisor._validate_component_isolation(config)

    def test_cli_help_and_discover_are_socket_free(self) -> None:
        for arguments in (["--help"], ["serve", "--help"], ["discover", "--help"]):
            with self.subTest(arguments=arguments):
                with self.assertRaises(SystemExit) as context:
                    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        supervisor.main(list(arguments))
                self.assertEqual(context.exception.code, 0)
        with tempfile.TemporaryDirectory(prefix="wobbegong-supervisor-") as raw:
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                result = supervisor.main(
                    ["discover", "--discovery-file", str(Path(raw) / "headless.json")]
                )
            self.assertEqual(result, 1)
            self.assertNotIn(str(raw), output.getvalue())

    def test_source_launchers_are_separate_from_the_existing_client(self) -> None:
        posix = (CLIENT_ROOT / "wobbegong-headless").read_text(encoding="utf-8")
        windows = (CLIENT_ROOT / "wobbegong-headless.cmd").read_text(encoding="utf-8")
        self.assertIn("wobbegong_local.supervisor", posix)
        self.assertIn("-I", posix)
        self.assertIn("wobbegong-headless", windows)
        self.assertIn("-I", windows)
        ordinary = (CLIENT_ROOT / "wobbegong-local").read_text(encoding="utf-8")
        self.assertNotIn("supervisor", ordinary)
        self.assertNotIn("updater", ordinary)


if __name__ == "__main__":
    unittest.main()
