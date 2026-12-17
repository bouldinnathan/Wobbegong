"""Adversarial checks that the synthetic GUI API cannot enter production paths.

These tests intentionally inspect source/configuration rather than importing a
test driver.  The GUI API is a disposable test harness and must remain absent
from normal client launchers, routes, assets, and package payloads.
"""

from __future__ import annotations

import ast
import importlib.util
from pathlib import Path
import sys
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[3]
CLIENT = ROOT / "clients" / "wobbegong-local"
GUI_API = ROOT / "testing" / "gui_api"
GTK_LAUNCHER = ROOT / "clients" / "linux-gtk4-spike" / "wobbegong-linux-spike"

FORBIDDEN_MARKERS = ("gui_api", "GuiTestApiV1", "GuiTestApiV2", "--allow-synthetic-ui", "--gui-api-version")


def source_files(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.rglob("*")
        if path.is_file()
        and path.suffix in {".py", ".js", ".html", ".css", ".cpp", ".h", ".qml", ".pro"}
    )


def production_source_files(root: Path) -> list[Path]:
    """Source files excluding any deliberately nested test-driver tree."""

    return [path for path in source_files(root) if "testing" not in path.relative_to(root).parts]


class GuiIsolationTests(unittest.TestCase):
    def test_v4_session_and_launcher_remain_in_excluded_testing_tree(self) -> None:
        for filename in ("gtk_core_v4.py", "run_gtk_v4.py"):
            self.assertTrue((GUI_API / filename).is_file())
        for root in (ROOT / "clients", ROOT / "packaging"):
            for path in production_source_files(root):
                source = path.read_text(encoding="utf-8")
                for marker in ("gtk_core_v4", "run_gtk_v4", "V4StdioCoreSession",
                               "GtkResponseController"):
                    self.assertNotIn(marker, source, str(path.relative_to(ROOT)))

    def test_test_launcher_requires_explicit_opt_in_before_backend_start(self) -> None:
        result = subprocess.run([sys.executable, str(GUI_API / "run.py"), "--backend", "web"],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"--allow-synthetic-ui", result.stderr)

    def test_normal_launchers_reject_test_flag_before_runtime_start(self) -> None:
        # Keep a second unknown flag so even an accidental test-flag addition
        # still stops at parsing, before opening a store, server, or GTK window.
        # Match the error itself: a flag accepted by the parser may appear in
        # its usage text, which must not count as a refusal.
        for launcher, arguments in (
            (CLIENT / "wobbegong-local", []),
            (CLIENT / "wobbegong-headless", ["serve"]),
            (GTK_LAUNCHER, []),
        ):
            for rejected in (["--allow-synthetic-ui", "--gui-api-exclusion-sentinel"],
                             ["--gui-api-version", "2", "--gui-api-exclusion-sentinel"]):
                with self.subTest(launcher=launcher.name, rejected=rejected):
                    expected_error = b"error: unrecognized arguments: " + " ".join(rejected).encode()
                    result = subprocess.run(
                        [sys.executable, "-I", "-B", str(launcher), *arguments, *rejected],
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, b"")
                    self.assertTrue(result.stderr.splitlines()[-1].endswith(expected_error), result.stderr)

    def test_local_web_server_exposes_only_normal_static_routes(self) -> None:
        server_path = CLIENT / "wobbegong_local" / "server.py"
        source = server_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(server_path))
        assignments: dict[str, ast.AST] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assignments[target.id] = node.value
        static = assignments.get("STATIC_FILES")
        self.assertIsNotNone(static, "normal server must retain an explicit static allowlist")
        self.assertNotIn("gui", ast.unparse(static).casefold())
        self.assertNotIn("/api/gui", source)
        self.assertNotIn("/api/test", source)

    def test_normal_web_assets_have_no_test_api_references(self) -> None:
        for path in source_files(CLIENT / "web"):
            text = path.read_text(encoding="utf-8").casefold()
            for marker in FORBIDDEN_MARKERS:
                self.assertNotIn(marker.casefold(), text, path.name)

    def test_plaintext_client_runtime_has_no_test_api_import_or_flag(self) -> None:
        runtime = CLIENT / "wobbegong_local"
        for path in source_files(runtime):
            text = path.read_text(encoding="utf-8").casefold()
            for marker in FORBIDDEN_MARKERS:
                self.assertNotIn(marker.casefold(), text, str(path.relative_to(ROOT)))
        for path in (CLIENT / "wobbegong-local", CLIENT / "wobbegong-headless", CLIENT / "wobbegong-local.cmd", CLIENT / "wobbegong-headless.cmd"):
            text = path.read_text(encoding="utf-8").casefold()
            for marker in FORBIDDEN_MARKERS:
                self.assertNotIn(marker.casefold(), text, path.name)

    def test_gtk_and_qt_normal_launchers_do_not_reference_test_api(self) -> None:
        roots = (
            ROOT / "clients" / "linux-gtk4-spike",
            ROOT / "clients" / "linux-qt6-qml-spike",
        )
        for root in roots:
            for path in production_source_files(root):
                text = path.read_text(encoding="utf-8").casefold()
                for marker in FORBIDDEN_MARKERS:
                    self.assertNotIn(marker.casefold(), text, str(path.relative_to(ROOT)))
        # The executable Python launcher has no suffix and is not discovered
        # by source_files(), unlike the imported __main__.py implementation.
        text = GTK_LAUNCHER.read_text(encoding="utf-8").casefold()
        for marker in FORBIDDEN_MARKERS:
            self.assertNotIn(marker.casefold(), text, str(GTK_LAUNCHER.relative_to(ROOT)))

    def test_normal_qt_project_excludes_separate_test_driver(self) -> None:
        project = ROOT / "clients" / "linux-qt6-qml-spike" / "app" / "app.pro"
        text = project.read_text(encoding="utf-8").casefold()
        self.assertNotIn("qt_driver", text)
        self.assertNotIn("gui-api-driver", text)
        self.assertNotIn("testing/gui_api", text)

    def test_private_packaging_allowlist_excludes_testing_tree(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "wobbegong_local_packaging",
            ROOT / "packaging" / "wobbegong-local-linux" / "build.py",
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        self.assertFalse(any("testing" in item for item in module.PYTHON_MODULES))
        self.assertFalse(any("gui" in item.casefold() for item in module.WEB_ASSETS))
        for portable in (False, True):
            with self.subTest(portable=portable):
                payload = module._payload_files(portable=portable)
                paths_and_origins = [*payload, *(item.origin for item in payload.values())]
                self.assertFalse(any("testing" in path.casefold() for path in paths_and_origins))
                self.assertFalse(any("gui_api" in path.casefold() for path in paths_and_origins))

    def test_gui_api_tree_is_not_imported_by_non_test_sources(self) -> None:
        if not GUI_API.exists():
            return
        for path in production_source_files(ROOT / "clients") + production_source_files(ROOT / "packaging"):
            text = path.read_text(encoding="utf-8").casefold()
            self.assertNotIn("testing.gui_api", text, str(path.relative_to(ROOT)))
            self.assertNotIn("testing/gui_api", text, str(path.relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
