#!/usr/bin/env python3
"""Adversarial tests for the read-only Linux desktop readiness preflight."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


sys.dont_write_bytecode = True
SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

import linux_desktop_readiness_preflight as preflight  # noqa: E402


class FakeBackend:
    """Complete deterministic host whose individual evidence can be removed."""

    def __init__(self) -> None:
        self.tools = {
            tool
            for specification in preflight.CANDIDATES.values()
            for tool in specification.tools
        } | {
            "accerciser",
            "appstreamcli",
            "desktop-file-validate",
            "dpkg-buildpackage",
            "dpkg-deb",
            "gdbus",
            "git",
            "gpg",
            "makepkg",
            "orca",
            "pacman",
            "python3",
            "qmake",
            "readelf",
            "repro",
            "reprotest",
        }
        self.packages = {
            package
            for specification in preflight.CANDIDATES.values()
            for package in specification.pkg_config
        }
        dependency_names = {
            dependency
            for specification in preflight.CANDIDATES.values()
            for dependency in specification.rust_dependencies
        }
        self.dependencies = {
            name: preflight.DependencyState(locked=True, cached=True)
            for name in dependency_names
        }
        self.at_spi_launcher = True
        self.git_root = b"/repo\n"
        self.git_status = b""
        self.git_tracked = b"README.md\0"
        self.git_index = b"H README.md\0"
        self.display = {
            "default_display": True,
            "gtk_import": True,
            "gtk_init": True,
        }
        self.session_bus = True
        self.at_spi_bus = True
        self.qmake_version = b"6.8.2\n"
        self.display_stderr = b""
        self.calls: list[tuple[str, tuple[str, ...], str]] = []
        self.dependency_calls: list[tuple[str, str]] = []

    def tool_present(self, name: str) -> bool:
        return name in self.tools

    @staticmethod
    def _ends(arguments: tuple[str, ...], suffix: tuple[str, ...]) -> bool:
        return len(arguments) >= len(suffix) and arguments[-len(suffix) :] == suffix

    def run_tool(
        self, name: str, arguments: tuple[str, ...], environment: str
    ) -> preflight.CommandResult:
        self.calls.append((name, arguments, environment))
        if name not in self.tools:
            return preflight.CommandResult(False, 127)
        if name == "python3":
            payload = (
                json.dumps(self.display, separators=(",", ":"), sort_keys=True) + "\n"
            ).encode("ascii")
            return preflight.CommandResult(
                True,
                0 if all(self.display.values()) else 1,
                payload,
                self.display_stderr,
            )
        if name == "qmake6":
            return preflight.CommandResult(True, 0, self.qmake_version)
        if name == "pkg-config":
            present = (
                len(arguments) == 2
                and arguments[0] == "--exists"
                and arguments[1] in self.packages
            )
            return preflight.CommandResult(True, 0 if present else 1)
        if name == "gdbus":
            if arguments[-1] == "org.freedesktop.DBus.ListNames":
                names = (
                    b"(['org.freedesktop.DBus', 'org.a11y.Bus'],)\n"
                    if self.at_spi_bus
                    else b"(['org.freedesktop.DBus'],)\n"
                )
                return preflight.CommandResult(
                    True, 0 if self.session_bus else 1, names
                )
            return preflight.CommandResult(True, 1)
        if name != "git":
            return preflight.CommandResult(True, 1)
        if self._ends(arguments, ("rev-parse", "--show-toplevel")):
            return preflight.CommandResult(True, 0, self.git_root)
        if self._ends(arguments, ("rev-parse", "--show-object-format")):
            return preflight.CommandResult(True, 0, b"sha1\n")
        if self._ends(arguments, ("rev-parse", "--verify", "HEAD")):
            return preflight.CommandResult(True, 0, b"a" * 40 + b"\n")
        if self._ends(arguments, ("cat-file", "-t", "HEAD")):
            return preflight.CommandResult(True, 0, b"commit\n")
        if self._ends(arguments, ("ls-files", "-z")):
            return preflight.CommandResult(True, 0, self.git_tracked)
        if self._ends(arguments, ("ls-files", "-v", "-z")):
            return preflight.CommandResult(True, 0, self.git_index)
        if self._ends(
            arguments,
            (
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
                "--ignore-submodules=none",
            ),
        ):
            return preflight.CommandResult(True, 0, self.git_status)
        return preflight.CommandResult(True, 1)

    def pkg_config_present(self, module: str) -> bool:
        result = self.run_tool("pkg-config", ("--exists", module), "minimal")
        return result.returncode == 0

    def dependency_state(
        self, name: str, lockfile: str = "Cargo.lock"
    ) -> preflight.DependencyState:
        self.dependency_calls.append((name, lockfile))
        return self.dependencies.get(
            name, preflight.DependencyState(locked=False, cached=False)
        )

    def any_regular_executable(self, paths: tuple[str, ...]) -> bool:
        self.assert_launcher_paths(paths)
        return self.at_spi_launcher

    @staticmethod
    def assert_launcher_paths(paths: tuple[str, ...]) -> None:
        if paths != preflight.AT_SPI_LAUNCHERS:
            raise AssertionError("unexpected executable-path probe")


class LinuxDesktopReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.backend = FakeBackend()
        self.root = Path("/repo")

    def report(self) -> dict[str, object]:
        return preflight.run_preflight(self.backend, self.root)

    def test_complete_evidence_passes_without_claiming_support_or_measurement(self) -> None:
        report = self.report()
        self.assertTrue(report["ready"])
        self.assertEqual(report["failures"], [])
        self.assertEqual(report["platform"], "linux_desktop")
        self.assertFalse(report["later_platform_probes_performed"])
        self.assertFalse(report["network_access_attempted"])
        self.assertFalse(report["performance_measurements_collected"])
        self.assertEqual(
            report["moratoria"],
            {"crypto_economic": "active", "workload_safety": "active"},
        )
        self.assertIn("linux_platform_support", report["nonclaims"])
        self.assertIn("framework_selection", report["nonclaims"])

    def test_dirty_untracked_or_root_mismatch_git_fails_closed(self) -> None:
        mutations = (
            ("git_status", b"?? untracked\n"),
            ("git_tracked", b""),
            ("git_index", b"S hidden\0"),
            ("git_index", b"h assumed\0"),
            ("git_root", b"/different\n"),
        )
        for field, value in mutations:
            with self.subTest(field=field, value=value):
                backend = FakeBackend()
                setattr(backend, field, value)
                report = preflight.run_preflight(backend, self.root)
                self.assertFalse(report["checks"]["git"]["passed"])
                self.assertIn("git.clean_tracked_head_unavailable", report["failures"])

    def test_display_requires_real_default_display_not_environment_or_init(self) -> None:
        self.backend.display["default_display"] = False
        report = self.report()
        display = report["checks"]["display"]
        self.assertTrue(display["checks"]["gtk_import"])
        self.assertTrue(display["checks"]["gtk_init"])
        self.assertFalse(display["checks"]["default_display"])
        self.assertFalse(display["passed"])
        self.assertIn("display.unusable", report["failures"])
        self.assertNotIn("DISPLAY", json.dumps(display))

    def test_display_probe_ignores_stderr_diagnostics(self) -> None:
        self.backend.display_stderr = b"MESA-EGL: warning: DRI3 device unavailable\n"
        report = self.report()
        self.assertTrue(report["checks"]["display"]["passed"])

    def test_system_backend_keeps_stdout_and_stderr_separate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-command-result-") as temporary:
            backend = preflight.SystemBackend(Path(temporary), cargo_roots=())
            result = backend.run_tool(
                "python3",
                (
                    "-c",
                    "import sys; sys.stdout.write('{\\\"ready\\\":true}\\n'); "
                    "sys.stderr.write('diagnostic noise\\n')",
                ),
                "minimal",
            )

        self.assertTrue(result.launched)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'{"ready":true}\n')
        self.assertEqual(result.stderr, b"diagnostic noise\n")

    def test_pkg_config_stderr_still_fails_silent_probe(self) -> None:
        backend = preflight.SystemBackend(self.root, cargo_roots=())
        result = preflight.CommandResult(True, 0, b"", b"diagnostic warning\n")
        with patch.object(backend, "run_tool", return_value=result):
            self.assertFalse(backend.pkg_config_present("gtk4"))

    def test_qt_requires_qmake6_and_never_executes_generic_qmake(self) -> None:
        self.backend.tools.remove("qmake6")
        report = self.report()
        qt = report["checks"]["candidates"]["candidates"]["qt_quick_cxx_qt"]
        self.assertTrue(qt["qmake"]["generic_qmake_present"])
        self.assertTrue(qt["qmake"]["generic_qmake_ignored"])
        self.assertFalse(qt["qmake"]["qmake6_present"])
        self.assertFalse(qt["passed"])
        self.assertFalse(any(name == "qmake" for name, _args, _env in self.backend.calls))

    def test_qmake6_must_identify_qt_six(self) -> None:
        self.backend.qmake_version = b"5.15.17\n"
        report = self.report()
        qt = report["checks"]["candidates"]["candidates"]["qt_quick_cxx_qt"]
        self.assertFalse(qt["qmake"]["qmake6_reports_qt6"])
        self.assertFalse(qt["passed"])

    def test_gtk_requires_locked_and_cached_gtk_rs_dependencies(self) -> None:
        self.backend.dependencies["gtk4"] = preflight.DependencyState(
            locked=True, cached=False
        )
        report = self.report()
        candidate_gate = report["checks"]["candidates"]
        gtk = candidate_gate["candidates"]["gtk4_gtk_rs"]
        self.assertFalse(gtk["rust_dependencies"]["gtk4"]["cached"])
        self.assertFalse(gtk["passed"])
        self.assertFalse(candidate_gate["passed"])

    def test_candidate_runtime_locks_preserve_all_six_paths(self) -> None:
        self.assertEqual(set(preflight.CANDIDATES), {
            "flutter_generated_bridge", "gtk4_gtk_rs", "native_kmp_compose",
            "qt_quick_cxx_qt", "slint_rust", "tauri2",
        })
        flutter = preflight.CANDIDATES["flutter_generated_bridge"]
        tauri = preflight.CANDIDATES["tauri2"]
        self.assertEqual(flutter.rust_dependencies, ("flutter_rust_bridge",))
        self.assertEqual(flutter.rust_lockfile, "clients/linux-flutter-candidate/bridge/Cargo.lock")
        self.assertEqual(tauri.rust_dependencies, ("tauri", "tauri-build"))
        self.assertEqual(tauri.rust_lockfile, "clients/linux-tauri-candidate/runtime/Cargo.lock")
        candidates = self.report()["checks"]["candidates"]["candidates"]
        for candidate_id in ("flutter_generated_bridge", "tauri2"):
            specification = preflight.CANDIDATES[candidate_id]
            self.assertEqual(candidates[candidate_id]["rust_lockfile"], specification.rust_lockfile)
            for dependency in specification.rust_dependencies:
                self.assertIn(
                    (dependency, specification.rust_lockfile), self.backend.dependency_calls
                )
        self.assertFalse(any(name == "flutter_rust_bridge_codegen"
                             for name, _ in self.backend.dependency_calls))
        for candidate_id in ("gtk4_gtk_rs", "native_kmp_compose", "qt_quick_cxx_qt"):
            self.assertEqual(preflight.CANDIDATES[candidate_id].rust_lockfile, "Cargo.lock")

    def test_generator_presence_never_substitutes_for_its_unresolved_pin(self) -> None:
        for missing in (None, "flutter_rust_bridge_codegen", "cargo-expand"):
            with self.subTest(missing=missing):
                backend = FakeBackend()
                if missing:
                    backend.tools.remove(missing)
                # Arbitrary installed tools and even a legacy root-package
                # answer cannot establish the separately declared generator pin.
                backend.dependencies["flutter_rust_bridge_codegen"] = preflight.DependencyState(
                    True, True
                )
                report = preflight.run_preflight(backend, self.root)
                flutter = report["checks"]["candidates"]["candidates"]["flutter_generated_bridge"]
                self.assertEqual(flutter["rust_dependencies"]["flutter_rust_bridge"],
                                 {"cached": True, "locked": True})
                self.assertEqual(flutter["rust_dependencies"]["flutter_rust_bridge_codegen"],
                                 {"cached": False, "locked": False})
                for tool in ("flutter_rust_bridge_codegen", "cargo-expand"):
                    self.assertEqual(flutter["tools"][tool], tool != missing)
                self.assertFalse(flutter["passed"])
                self.assertFalse(any(name in ("flutter_rust_bridge_codegen", "cargo-expand")
                                     for name, _, _ in backend.calls))

    def test_three_materially_distinct_serious_toolchains_are_required(self) -> None:
        for candidate_id in (
            "flutter_generated_bridge",
            "native_kmp_compose",
            "slint_rust",
        ):
            for dependency in preflight.CANDIDATES[candidate_id].rust_dependencies:
                self.backend.dependencies[dependency] = preflight.DependencyState(
                    locked=False, cached=False
                )
        report = self.report()
        candidates = report["checks"]["candidates"]
        self.assertEqual(candidates["serious_candidate_ready_count"], 2)
        self.assertEqual(candidates["required_serious_candidate_count"], 3)
        self.assertFalse(candidates["passed"])

    def test_session_bus_and_accessibility_are_independent_fail_closed_gates(self) -> None:
        self.backend.session_bus = False
        self.backend.at_spi_bus = False
        self.backend.tools.remove("orca")
        report = self.report()
        self.assertFalse(report["checks"]["session_bus"]["passed"])
        self.assertFalse(report["checks"]["accessibility"]["passed"])
        self.assertIn("session_bus.unusable", report["failures"])
        self.assertIn("accessibility.unavailable", report["failures"])

    def test_both_distro_packaging_stacks_and_common_tools_are_required(self) -> None:
        for missing, group in (
            ("dpkg-deb", "debian"),
            ("repro", "arch"),
            ("appstreamcli", "common"),
        ):
            with self.subTest(missing=missing):
                backend = FakeBackend()
                backend.tools.remove(missing)
                report = preflight.run_preflight(backend, self.root)
                packaging = report["checks"]["packaging"]
                self.assertFalse(packaging[group]["passed"])
                self.assertFalse(packaging["passed"])
                self.assertIn("packaging.incomplete", report["failures"])

    def test_report_is_one_canonical_json_line(self) -> None:
        payload = preflight.canonical_json(self.report())
        self.assertTrue(payload.endswith(b"\n"))
        self.assertEqual(payload.count(b"\n"), 1)
        document = json.loads(payload)
        self.assertEqual(payload, preflight.canonical_json(document))

    def test_probe_command_surface_has_no_installer_downloader_or_benchmark(self) -> None:
        self.report()
        invoked = {name for name, _arguments, _environment in self.backend.calls}
        self.assertLessEqual(invoked, {"gdbus", "git", "pkg-config", "python3", "qmake6"})
        flattened = " ".join(
            (name + " " + " ".join(arguments)).lower()
            for name, arguments, _environment in self.backend.calls
        )
        for forbidden in (" install", " download", " fetch", " benchmark", " perf "):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, flattened)


class ExactCargoDependencyTests(unittest.TestCase):
    SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
    PROJECT_LOCKS = (
        ("flutter_generated_bridge", "clients/linux-flutter-candidate/bridge/Cargo.lock",
         (("flutter_rust_bridge", "2.13.0"),)),
        ("tauri2", "clients/linux-tauri-candidate/runtime/Cargo.lock",
         (("tauri", "2.12.5"), ("tauri-build", "2.7.4"))),
    )

    @staticmethod
    def _candidate(root: Path, cargo_root: Path, candidate_id: str) -> dict[str, object]:
        backend = FakeBackend()
        system = preflight.SystemBackend(root, cargo_roots=(cargo_root,))
        with patch.object(backend, "dependency_state", side_effect=system.dependency_state):
            return preflight._candidate_checks(backend)["candidates"][candidate_id]

    @staticmethod
    def _write_lock(
        root: Path,
        packages: tuple[tuple[str, str, str], ...],
        source: str = "registry+https://github.com/rust-lang/crates.io-index",
    ) -> None:
        ExactCargoDependencyTests._write_lock_at(
            root / "Cargo.lock", packages, source
        )

    @staticmethod
    def _write_lock_at(
        lock: Path,
        packages: tuple[tuple[str, str, str], ...],
        source: str = "registry+https://github.com/rust-lang/crates.io-index",
    ) -> None:
        sections = [
            "\n".join(
                (
                    "[[package]]",
                    f'name = "{name}"',
                    f'version = "{version}"',
                    f'source = "{source}"',
                    f'checksum = "{checksum}"',
                )
            )
            for name, version, checksum in packages
        ]
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text(
            "# generated test lock\nversion = 4\n\n" + "\n\n".join(sections) + "\n",
            encoding="utf-8",
        )

    @staticmethod
    def _cache_archive(
        cargo_root: Path,
        name: str,
        version: str,
        payload: bytes,
        registry: str = "github.com-1ecc6299db9ec823",
    ) -> None:
        cache = cargo_root / "registry" / "cache" / registry
        cache.mkdir(parents=True, exist_ok=True)
        (cache / f"{name}-{version}.crate").write_bytes(payload)

    def test_wrong_version_cache_does_not_satisfy_exact_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-cargo-preflight-") as temporary:
            root = Path(temporary)
            cargo_root = root / "cargo-home"
            payload = b"exact locked archive"
            checksum = hashlib.sha256(payload).hexdigest()
            self._write_lock(root, (("gtk4", "1.2.3", checksum),))
            self._cache_archive(cargo_root, "gtk4", "9.9.9", payload)

            backend = preflight.SystemBackend(root, cargo_roots=(cargo_root,))
            wrong = backend.dependency_state("gtk4")
            self.assertTrue(wrong.locked)
            self.assertFalse(wrong.cached)

            self._cache_archive(cargo_root, "gtk4", "1.2.3", payload)
            exact = backend.dependency_state("gtk4")
            self.assertTrue(exact.locked)
            self.assertTrue(exact.cached)

    def test_project_locks_do_not_fall_back_to_root_or_wrong_cached_versions(self) -> None:
        for candidate_id, lockfile, packages in self.PROJECT_LOCKS:
            with self.subTest(candidate=candidate_id), tempfile.TemporaryDirectory(
                prefix="wobbegong-candidate-lock-"
            ) as temporary:
                root = Path(temporary)
                cargo_root = root / "cargo-home"
                payload = b"exact candidate dependency"
                checksum = hashlib.sha256(payload).hexdigest()
                self._write_lock(root, tuple((name, "9.9.9", checksum) for name, _ in packages))
                for name, _ in packages:
                    self._cache_archive(cargo_root, name, "9.9.9", payload)
                missing = self._candidate(root, cargo_root, candidate_id)
                for name, _ in packages:
                    self.assertEqual(missing["rust_dependencies"][name],
                                     {"cached": False, "locked": False})

                self._write_lock_at(root / lockfile,
                                    tuple((name, version, checksum) for name, version in packages))
                wrong_version = self._candidate(root, cargo_root, candidate_id)
                for name, _ in packages:
                    self.assertEqual(wrong_version["rust_dependencies"][name],
                                     {"cached": False, "locked": True})
                self.assertFalse(wrong_version["passed"])

                for name, version in packages:
                    self._cache_archive(cargo_root, name, version, payload)
                exact = self._candidate(root, cargo_root, candidate_id)
                for name, _ in packages:
                    self.assertEqual(exact["rust_dependencies"][name],
                                     {"cached": True, "locked": True})
                if candidate_id == "tauri2":
                    self.assertTrue(exact["passed"])
                else:
                    # Both tools are present in the synthetic host; the runtime
                    # cache still cannot qualify unknown generator provenance.
                    self.assertTrue(exact["tools"]["flutter_rust_bridge_codegen"])
                    self.assertTrue(exact["tools"]["cargo-expand"])
                    self.assertEqual(exact["rust_dependencies"]["flutter_rust_bridge_codegen"],
                                     {"cached": False, "locked": False})
                    self.assertFalse(exact["passed"])

    def test_project_lock_wrong_package_and_symlink_paths_are_refused(self) -> None:
        for candidate_id, lockfile, packages in self.PROJECT_LOCKS:
            for kind in ("wrong-package", "file-link", "parent-link"):
                with self.subTest(candidate=candidate_id, kind=kind), tempfile.TemporaryDirectory(
                    prefix="wobbegong-candidate-lock-"
                ) as temporary:
                    root = Path(temporary)
                    cargo_root = root / "cargo-home"
                    payload = b"valid root decoy"
                    checksum = hashlib.sha256(payload).hexdigest()
                    locked = tuple((name, version, checksum) for name, version in packages)
                    self._write_lock(root, locked)
                    for name, version in packages:
                        self._cache_archive(cargo_root, name, version, payload)
                    project = root / lockfile
                    if kind == "parent-link":
                        target = root / "real-clients"
                        target.mkdir()
                        (root / "clients").symlink_to(target, target_is_directory=True)
                        self._write_lock_at(project, locked)
                    elif kind == "file-link":
                        project.parent.mkdir(parents=True)
                        project.symlink_to(root / "Cargo.lock")
                    else:
                        self._write_lock_at(project, (("unrelated-runtime", "1.0.0", checksum),))
                    refused = self._candidate(root, cargo_root, candidate_id)
                    for name, _ in packages:
                        self.assertEqual(refused["rust_dependencies"][name],
                                         {"cached": False, "locked": False})
                    self.assertFalse(refused["passed"])

    def test_candidate_lockfile_is_checked_instead_of_root_lockfile(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="wobbegong-cargo-preflight-"
        ) as temporary:
            root = Path(temporary)
            cargo_root = root / "cargo-home"
            candidate_lock = "clients/linux-slint-rust-candidate/Cargo.lock"
            payload = b"candidate-specific locked archive"
            checksum = hashlib.sha256(payload).hexdigest()
            self._write_lock(root, (("slint", "1.16.1", "0" * 64),))
            self._write_lock_at(
                root / candidate_lock,
                (("slint", "1.16.1", checksum),),
            )
            self._cache_archive(cargo_root, "slint", "1.16.1", payload)

            backend = preflight.SystemBackend(root, cargo_roots=(cargo_root,))
            root_state = backend.dependency_state("slint")
            candidate_state = backend.dependency_state("slint", candidate_lock)

            self.assertTrue(root_state.locked)
            self.assertFalse(root_state.cached)
            self.assertTrue(candidate_state.locked)
            self.assertTrue(candidate_state.cached)

    def test_slint_candidate_tracks_only_dependencies_in_its_lockfile(self) -> None:
        specification = preflight.CANDIDATES["slint_rust"]
        self.assertEqual(
            specification.rust_lockfile,
            "clients/linux-slint-rust-candidate/Cargo.lock",
        )
        self.assertEqual(specification.rust_dependencies, ("slint",))

    def test_candidate_lockfile_symlink_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="wobbegong-cargo-preflight-"
        ) as temporary:
            root = Path(temporary)
            outside = root.parent / f"{root.name}-outside.lock"
            outside.write_text(
                '# lock\nversion = 4\n\n[[package]]\nname = "slint"\n'
                'version = "1.16.1"\nsource = "'
                + self.SOURCE
                + '"\nchecksum = "'
                + "0" * 64
                + '"\n',
                encoding="utf-8",
            )
            candidate_lock = root / "clients/linux-slint-rust-candidate/Cargo.lock"
            candidate_lock.parent.mkdir(parents=True)
            candidate_lock.symlink_to(outside)
            try:
                backend = preflight.SystemBackend(root, cargo_roots=())
                state = backend.dependency_state(
                    "slint", "clients/linux-slint-rust-candidate/Cargo.lock"
                )
                self.assertFalse(state.locked)
                self.assertFalse(state.cached)
            finally:
                outside.unlink(missing_ok=True)

    def test_candidate_lockfile_path_traversal_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="wobbegong-cargo-preflight-"
        ) as temporary:
            root = Path(temporary)
            self._write_lock(root, (("slint", "1.16.1", "0" * 64),))
            backend = preflight.SystemBackend(root, cargo_roots=())
            state = backend.dependency_state("slint", "../Cargo.lock")
            self.assertFalse(state.locked)
            self.assertFalse(state.cached)

    def test_candidate_lockfile_symlinked_parent_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="wobbegong-cargo-preflight-"
        ) as temporary:
            root = Path(temporary)
            outside = root.parent / f"{root.name}-outside"
            outside.mkdir()
            self._write_lock(outside, (("slint", "1.16.1", "0" * 64),))
            (root / "clients").symlink_to(outside, target_is_directory=True)
            try:
                backend = preflight.SystemBackend(root, cargo_roots=())
                state = backend.dependency_state(
                    "slint", "clients/Cargo.lock"
                )
                self.assertFalse(state.locked)
                self.assertFalse(state.cached)
            finally:
                (root / "clients").unlink(missing_ok=True)
                (outside / "Cargo.lock").unlink(missing_ok=True)
                outside.rmdir()

    def test_current_cargo_git_cache_identifier_is_supported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-cargo-preflight-") as temporary:
            root = Path(temporary)
            cargo_root = root / "cargo-home"
            payload = b"current Cargo git cache identifier"
            checksum = hashlib.sha256(payload).hexdigest()
            self._write_lock(root, (("gtk4", "1.2.3", checksum),))
            self._cache_archive(
                cargo_root,
                "gtk4",
                "1.2.3",
                payload,
                registry="github.com-25cdd57fae9f0462",
            )

            backend = preflight.SystemBackend(root, cargo_roots=(cargo_root,))
            self.assertTrue(backend.dependency_state("gtk4").cached)

    def test_sparse_cache_archive_satisfies_git_index_lock_by_checksum(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-cargo-preflight-") as temporary:
            root = Path(temporary)
            cargo_root = root / "cargo-home"
            payload = b"sparse cache for the crates.io registry"
            checksum = hashlib.sha256(payload).hexdigest()
            self._write_lock(root, (("gtk4", "1.2.3", checksum),))
            self._cache_archive(
                cargo_root,
                "gtk4",
                "1.2.3",
                payload,
                registry="index.crates.io-1949cf8c6b5b557f",
            )

            backend = preflight.SystemBackend(root, cargo_roots=(cargo_root,))
            self.assertTrue(backend.dependency_state("gtk4").cached)

    def test_sparse_cache_archive_satisfies_sparse_index_lock_by_checksum(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-cargo-preflight-") as temporary:
            root = Path(temporary)
            cargo_root = root / "cargo-home"
            payload = b"sparse cache for a sparse crates.io lock"
            checksum = hashlib.sha256(payload).hexdigest()
            self._write_lock(
                root,
                (("gtk4", "1.2.3", checksum),),
                source="registry+sparse+https://index.crates.io/",
            )
            self._cache_archive(
                cargo_root,
                "gtk4",
                "1.2.3",
                payload,
                registry="index.crates.io-1949cf8c6b5b557f",
            )

            backend = preflight.SystemBackend(root, cargo_roots=(cargo_root,))
            self.assertTrue(backend.dependency_state("gtk4").cached)

    def test_checksum_correct_archive_in_wrong_registry_cache_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-cargo-preflight-") as temporary:
            root = Path(temporary)
            cargo_root = root / "cargo-home"
            payload = b"exact bytes in wrong registry"
            checksum = hashlib.sha256(payload).hexdigest()
            self._write_lock(root, (("gtk4", "1.2.3", checksum),))
            self._cache_archive(
                cargo_root,
                "gtk4",
                "1.2.3",
                payload,
                registry="alternate.example-0000000000000000",
            )

            backend = preflight.SystemBackend(root, cargo_roots=(cargo_root,))
            self.assertFalse(backend.dependency_state("gtk4").cached)

            self._cache_archive(cargo_root, "gtk4", "1.2.3", payload)
            self.assertTrue(backend.dependency_state("gtk4").cached)

    def test_exact_archive_with_wrong_checksum_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-cargo-preflight-") as temporary:
            root = Path(temporary)
            cargo_root = root / "cargo-home"
            expected = hashlib.sha256(b"expected archive").hexdigest()
            self._write_lock(root, (("gtk4", "1.2.3", expected),))
            self._cache_archive(cargo_root, "gtk4", "1.2.3", b"tampered archive")

            state = preflight.SystemBackend(
                root, cargo_roots=(cargo_root,)
            ).dependency_state("gtk4")
            self.assertTrue(state.locked)
            self.assertFalse(state.cached)

    def test_every_locked_version_of_named_dependency_must_be_cached(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-cargo-preflight-") as temporary:
            root = Path(temporary)
            cargo_root = root / "cargo-home"
            first = b"first version"
            second = b"second version"
            self._write_lock(
                root,
                (
                    ("gtk4", "1.2.3", hashlib.sha256(first).hexdigest()),
                    ("gtk4", "2.0.0", hashlib.sha256(second).hexdigest()),
                ),
            )
            self._cache_archive(cargo_root, "gtk4", "1.2.3", first)
            backend = preflight.SystemBackend(root, cargo_roots=(cargo_root,))
            self.assertFalse(backend.dependency_state("gtk4").cached)

            self._cache_archive(cargo_root, "gtk4", "2.0.0", second)
            self.assertTrue(backend.dependency_state("gtk4").cached)

    @staticmethod
    def _write_vendor_package(
        root: Path,
        *,
        name: str,
        version: str,
        package_checksum: str,
        configured: bool,
    ) -> Path:
        vendor = root / "vendor"
        package = vendor / f"{name}-{version}"
        source = package / "src"
        source.mkdir(parents=True)
        manifest = (
            f'[package]\nname = "{name}"\nversion = "{version}"\n'
        ).encode("utf-8")
        library = b"pub fn fixture() {}\n"
        (package / "Cargo.toml").write_bytes(manifest)
        (source / "lib.rs").write_bytes(library)
        checksum = {
            "files": {
                "Cargo.toml": hashlib.sha256(manifest).hexdigest(),
                "src/lib.rs": hashlib.sha256(library).hexdigest(),
            },
            "package": package_checksum,
        }
        (package / ".cargo-checksum.json").write_text(
            json.dumps(checksum, separators=(",", ":"), sort_keys=True),
            encoding="utf-8",
        )
        if configured:
            cargo = root / ".cargo"
            cargo.mkdir()
            (cargo / "config.toml").write_text(
                "\n".join(
                    (
                        "[source.crates-io]",
                        'replace-with = "vendored-sources"',
                        "[source.vendored-sources]",
                        'directory = "vendor"',
                        "",
                    )
                ),
                encoding="utf-8",
            )
        return package

    def test_only_correctly_configured_exact_verified_vendor_can_pass(self) -> None:
        for configured, expected in ((False, False), (True, True)):
            with self.subTest(configured=configured):
                with tempfile.TemporaryDirectory(
                    prefix="wobbegong-cargo-preflight-"
                ) as temporary:
                    root = Path(temporary)
                    package_checksum = hashlib.sha256(b"package").hexdigest()
                    self._write_lock(
                        root, (("gtk4", "1.2.3", package_checksum),)
                    )
                    self._write_vendor_package(
                        root,
                        name="gtk4",
                        version="1.2.3",
                        package_checksum=package_checksum,
                        configured=configured,
                    )
                    state = preflight.SystemBackend(
                        root, cargo_roots=()
                    ).dependency_state("gtk4")
                    self.assertTrue(state.locked)
                    self.assertEqual(state.cached, expected)

    def test_tampered_or_wrong_version_vendor_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wobbegong-cargo-preflight-") as temporary:
            root = Path(temporary)
            package_checksum = hashlib.sha256(b"package").hexdigest()
            self._write_lock(root, (("gtk4", "1.2.3", package_checksum),))
            wrong = self._write_vendor_package(
                root,
                name="gtk4",
                version="9.9.9",
                package_checksum=package_checksum,
                configured=True,
            )
            backend = preflight.SystemBackend(root, cargo_roots=())
            self.assertFalse(backend.dependency_state("gtk4").cached)

            exact = root / "vendor/gtk4-1.2.3"
            wrong.rename(exact)
            manifest = exact / "Cargo.toml"
            manifest.write_text(
                '[package]\nname = "gtk4"\nversion = "1.2.3"\n',
                encoding="utf-8",
            )
            self.assertFalse(backend.dependency_state("gtk4").cached)


if __name__ == "__main__":
    unittest.main()
