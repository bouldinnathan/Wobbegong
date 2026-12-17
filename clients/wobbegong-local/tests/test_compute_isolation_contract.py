"""Isolation contract between Wobbegong Local and shared-compute work.

The tests are deliberately platform-neutral and use only the Python standard
library.  They do not invoke Cargo, build a Rust crate, or open a socket: the
messaging client must remain runnable and testable on its own.
"""

from __future__ import annotations

import ast
import inspect
import io
import json
import os
import re
import subprocess
import sys
import unittest
from html.parser import HTMLParser
from http import HTTPStatus
from http.client import HTTPMessage
from pathlib import Path
from types import SimpleNamespace


CLIENT_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_ROOT = CLIENT_ROOT.parents[1]
PACKAGE_ROOT = CLIENT_ROOT / "wobbegong_local"
WEB_ROOT = CLIENT_ROOT / "web"

if str(CLIENT_ROOT) not in sys.path:
    sys.path.insert(0, str(CLIENT_ROOT))

from wobbegong_local.demo import demo_state  # noqa: E402
from wobbegong_local.server import (  # noqa: E402
    SESSION_HEADER,
    STATIC_FILES,
    LocalClientRequestHandler,
)
from wobbegong_local.store import LocalClientStore  # noqa: E402


AUTHORITY = "127.0.0.1:8765"
ORIGIN = f"http://{AUTHORITY}"
CAPABILITY = "isolation-contract-capability"

MESSAGING_API_ROUTES = frozenset(
    {
        "/api/snapshot",
        "/api/search",
        "/api/select-channel",
        "/api/messages",
        "/api/reactions",
        "/api/threads",
        "/api/channels",
    }
)
MUTATION_ROUTES = frozenset(
    {
        "/api/select-channel",
        "/api/messages",
        "/api/reactions",
        "/api/threads",
        "/api/channels",
    }
)
EXPECTED_STATE_ROOT = frozenset(
    {
        "format",
        "version",
        "profile",
        "communities",
        "categories",
        "channels",
        "messages",
        "threads",
        "members",
        "read_markers",
        "active_community_id",
        "active_channel_id",
        "meta",
    }
)
FORBIDDEN_STATE_KEY_PARTS = (
    "compute",
    "contribut",
    "workload",
    "worker",
    "job",
    "scheduler",
    "capacity",
    "cpu",
    "gpu",
    "egress",
    "foreground",
    "consent",
    "moratorium",
    "economic",
    "reward",
    "market",
    "wallet",
    "ledger",
)
FORBIDDEN_RUNTIME_REFERENCES = (
    "crates/",
    "crates\\",
    "contributor-control",
    "contributor_control",
    "contributor-service",
    "contributor_service",
    "wobbegong-contributor-control",
    "wobbegong_contributor_control",
    "wobbegong-contributor-service",
    "wobbegong_contributor_service",
    "wobbegong-capacity-bank",
    "wobbegong_capacity_bank",
    "wobbegong-resource-ledger",
    "wobbegong_resource_ledger",
    "wobbegong-work-verification",
    "wobbegong_work_verification",
)


class _AssetReferenceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.references: list[str] = []

    def handle_starttag(
        self,
        tag: str,
        attributes: list[tuple[str, str | None]],
    ) -> None:
        if tag not in {"link", "script", "img", "audio", "video", "source", "iframe"}:
            return
        for name, value in attributes:
            if name in {"href", "src"} and value is not None:
                self.references.append(value)


class _MemoryRouteHandler(LocalClientRequestHandler):
    """Run route dispatch through byte streams rather than a network socket."""

    def __init__(
        self,
        *,
        method: str,
        path: str,
        headers: dict[str, str],
    ) -> None:
        self.server = SimpleNamespace(
            store=object(),
            web_root=WEB_ROOT,
            server_address=("127.0.0.1", 8765),
            capability=CAPABILITY,
        )
        self.command = method
        self.path = path
        self.request_version = "HTTP/1.1"
        self.close_connection = False
        self.rfile = io.BytesIO()
        self.wfile = io.BytesIO()
        self.headers = HTTPMessage()
        for name, value in headers.items():
            self.headers[name] = value
        self.response_status: HTTPStatus | None = None
        self.response_headers: dict[str, str] = {}

    def send_response(self, code: int, message: str | None = None) -> None:
        del message
        self.response_status = HTTPStatus(code)

    def send_header(self, keyword: str, value: str) -> None:
        self.response_headers[keyword] = value

    def end_headers(self) -> None:
        return

    def dispatch(self) -> "_MemoryRouteHandler":
        getattr(self, f"do_{self.command}")()
        return self


def _all_mapping_keys(value: object) -> set[str]:
    pending = [value]
    keys: set[str] = set()
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            keys.update(str(key) for key in current)
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return keys


class DependencyIsolationTests(unittest.TestCase):
    def test_python_runtime_imports_only_stdlib_and_local_modules(self) -> None:
        stdlib = getattr(sys, "stdlib_module_names", frozenset())
        self.assertTrue(stdlib, "Python must expose its standard-library module set")
        for source_path in sorted(PACKAGE_ROOT.glob("*.py")):
            tree = ast.parse(source_path.read_text(encoding="utf-8"), source_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    imported = [node.module or ""]
                else:
                    continue
                for module_name in imported:
                    root = module_name.split(".", 1)[0]
                    self.assertIn(
                        root,
                        stdlib,
                        f"{source_path.name} gained non-stdlib import {module_name!r}",
                    )

    def test_client_has_no_compute_build_or_manifest_edge(self) -> None:
        for filename in (
            "Cargo.toml",
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            "requirements.txt",
        ):
            self.assertFalse((CLIENT_ROOT / filename).exists(), filename)

        contributor_manifest = REPOSITORY_ROOT / "crates" / "contributor-control" / "Cargo.toml"
        service_manifest = REPOSITORY_ROOT / "crates" / "contributor-service" / "Cargo.toml"
        manifest_text = contributor_manifest.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"(?m)^\[(?:[^]]+\.)?dependencies\]\s*$", manifest_text),
            "the isolated contributor controller unexpectedly gained dependencies",
        )
        controller_consumers: set[str] = set()
        service_consumers: set[str] = set()
        for path in sorted((REPOSITORY_ROOT / "crates").glob("*/Cargo.toml")):
            if path == contributor_manifest:
                continue
            other_manifest = path.read_text(encoding="utf-8").casefold()
            if "contributor-control" in other_manifest:
                controller_consumers.add(path.parent.name)
            if path != service_manifest and "contributor-service" in other_manifest:
                service_consumers.add(path.parent.name)

        self.assertLessEqual(controller_consumers, {"contributor-service"})
        self.assertEqual(service_consumers, set())
        if service_manifest.exists():
            self.assertEqual(controller_consumers, {"contributor-service"})
            service_text = service_manifest.read_text(encoding="utf-8").casefold()
            local_dependency_paths = {
                value
                for value in re.findall(r'\bpath\s*=\s*"([^"]+)"', service_text)
                if value.startswith("../")
            }
            self.assertEqual(local_dependency_paths, {"../contributor-control"})
            for forbidden_edge in (
                "client-core-api",
                "client-core-stdio-host",
                "clients/wobbegong-local",
                "wobbegong_local",
                "wobbegong-protocol",
            ):
                self.assertNotIn(forbidden_edge, service_text)
            for source_path in sorted(service_manifest.parent.rglob("*.rs")):
                service_source = source_path.read_text(encoding="utf-8").casefold()
                for forbidden_reference in (
                    "wobbegong_client_core_api",
                    "wobbegong_client_core_stdio_host",
                    "clients/wobbegong-local",
                    "wobbegong_local",
                    "wobbegong_protocol",
                ):
                    self.assertNotIn(forbidden_reference, service_source)

    def test_runtime_tree_contains_no_crate_or_bridge_reference(self) -> None:
        runtime_paths = [
            *sorted(PACKAGE_ROOT.glob("*.py")),
            *sorted(WEB_ROOT.iterdir()),
            CLIENT_ROOT / "wobbegong-local",
            CLIENT_ROOT / "wobbegong-local.cmd",
        ]
        for path in runtime_paths:
            if not path.is_file():
                continue
            folded = path.read_text(encoding="utf-8").casefold()
            for marker in FORBIDDEN_RUNTIME_REFERENCES:
                self.assertNotIn(marker, folded, f"{path.name} references {marker}")

    def test_isolated_python_round_trip_never_requests_compute_modules(self) -> None:
        program = f"""
import importlib.abc
import pathlib
import sys
import tempfile

sys.path.insert(0, {str(CLIENT_ROOT)!r})

class DenyCompute(importlib.abc.MetaPathFinder):
    denied = ('contributor', 'compute', 'capacity_bank', 'resource_ledger', 'work_verification')
    attempts = []
    def find_spec(self, fullname, path=None, target=None):
        canonical = fullname.casefold().replace('-', '_')
        if any(part in canonical for part in self.denied):
            self.attempts.append(fullname)
            raise ModuleNotFoundError(fullname)
        return None

guard = DenyCompute()
sys.meta_path.insert(0, guard)
from wobbegong_local import LocalClientStore

with tempfile.TemporaryDirectory(prefix='wobbegong-isolated-') as root:
    path = pathlib.Path(root) / 'state.json'
    created = LocalClientStore.create_demo(path)
    assert created.snapshot()['format'] == 'org.wobbegong.local-client/v1'
    assert LocalClientStore(path).snapshot()['messages']
assert guard.attempts == [], guard.attempts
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
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class MessagingBoundaryTests(unittest.TestCase):
    def test_server_and_web_expose_only_messaging_api_routes(self) -> None:
        route_pattern = re.compile(r"['\"](/api/[a-z-]+)")
        server_routes = set(
            route_pattern.findall(
                (PACKAGE_ROOT / "server.py").read_text(encoding="utf-8")
            )
        )
        web_routes = set(
            route_pattern.findall((WEB_ROOT / "app.js").read_text(encoding="utf-8"))
        )
        self.assertEqual(server_routes, set(MESSAGING_API_ROUTES))
        self.assertEqual(web_routes, set(MESSAGING_API_ROUTES))
        self.assertEqual(LocalClientRequestHandler._JSON_ROUTES, MUTATION_ROUTES)

    def test_compute_shaped_routes_and_assets_are_absent_at_dispatch(self) -> None:
        get_headers = {
            "Host": AUTHORITY,
            "Sec-Fetch-Site": "same-origin",
            SESSION_HEADER: CAPABILITY,
        }
        post_headers = {
            **get_headers,
            "Origin": ORIGIN,
        }
        for path in (
            "/api/compute",
            "/api/contributor",
            "/api/jobs",
            "/api/workloads",
            "/api/capacity",
        ):
            with self.subTest(method="GET", path=path):
                response = _MemoryRouteHandler(
                    method="GET", path=path, headers=get_headers
                ).dispatch()
                self.assertEqual(response.response_status, HTTPStatus.NOT_FOUND)
            with self.subTest(method="POST", path=path):
                response = _MemoryRouteHandler(
                    method="POST", path=path, headers=post_headers
                ).dispatch()
                self.assertEqual(response.response_status, HTTPStatus.NOT_FOUND)

        for path in ("/compute.js", "/contributor.js", "/worker.js"):
            with self.subTest(asset=path):
                response = _MemoryRouteHandler(
                    method="GET",
                    path=path,
                    headers={"Host": AUTHORITY},
                ).dispatch()
                self.assertEqual(response.response_status, HTTPStatus.NOT_FOUND)

    def test_asset_inventory_is_closed_and_local_to_the_client(self) -> None:
        expected_files = {
            "app.js",
            "demo-state.js",
            "index.html",
            "session.js",
            "styles.css",
        }
        self.assertEqual(
            {path.name for path in WEB_ROOT.iterdir() if path.is_file()},
            expected_files,
        )
        self.assertEqual(
            set(STATIC_FILES.values()),
            {"app.js", "demo-state.js", "index.html", "styles.css"},
        )

        parser = _AssetReferenceParser()
        parser.feed((WEB_ROOT / "index.html").read_text(encoding="utf-8"))
        self.assertEqual(
            set(parser.references),
            {"app.js", "demo-state.js", "session.js", "styles.css"},
        )
        for reference in parser.references:
            self.assertNotIn("..", Path(reference).parts)
            self.assertFalse(reference.startswith(("/", "\\")))
            self.assertNotIn(":", reference)

    def test_persisted_schema_has_no_compute_control_state(self) -> None:
        seeded = demo_state()
        self.assertEqual(set(seeded), set(EXPECTED_STATE_ROOT))
        keys = _all_mapping_keys(seeded)
        for key in keys:
            canonical = key.casefold().replace("-", "_")
            for forbidden in FORBIDDEN_STATE_KEY_PARTS:
                self.assertNotIn(forbidden, canonical, f"compute state key: {key}")

        projection = (WEB_ROOT / "demo-state.js").read_text(encoding="utf-8")
        prefix = '"use strict";\nwindow.WOBBEGONG_DEMO_STATE = '
        self.assertTrue(projection.startswith(prefix))
        projected_state = json.loads(projection[len(prefix) :].rstrip(";\n"))
        self.assertEqual(projected_state, seeded)

        public_methods = {
            name
            for name, member in inspect.getmembers(LocalClientStore, inspect.isfunction)
            if not name.startswith("_")
        }
        self.assertEqual(
            public_methods,
            {
                "add_reaction",
                "create_channel",
                "create_thread",
                "mark_read",
                "react",
                "reply",
                "search",
                "select_channel",
                "send_message",
                "set_presence",
                "snapshot",
            },
        )

    def test_contribution_panel_is_static_disabled_disclosure_only(self) -> None:
        source = (WEB_ROOT / "app.js").read_text(encoding="utf-8")
        start = source.index('heading.textContent = "Contribution lab";')
        end = source.index("\nasync function promptForChannel", start)
        branch = source[start:end]

        self.assertIn('gateTitle.textContent = "Both safety gates remain active";', branch)
        self.assertIn(
            '["Shared compute", "Only a separate off-by-default local controller model exists; it executes no work."]',
            branch,
        )
        self.assertRegex(
            branch,
            r"switchControl\(title,\s*false,\s*\(\) => \{\},\s*true\)",
        )
        for active_operation in (
            "api(",
            "demoApi(",
            "fetch(",
            "localStorage",
            "sessionStorage",
            "WebSocket",
            "Worker(",
        ):
            self.assertNotIn(active_operation, branch)

        initial_state = source[source.index("const state = {") : source.index("const elements")]
        self.assertNotRegex(
            initial_state.casefold(),
            r"compute|contribut|workload|worker|job|capacity|consent",
        )


if __name__ == "__main__":
    unittest.main(verbosity=0)
