"""Regression tests for the ephemeral INTERNAL-ONLY Linux staging fixture."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


_DIRECTORY = Path(__file__).resolve(strict=True).parent
_SPEC = importlib.util.spec_from_file_location(
    "wobbegong_internal_linux_stage", _DIRECTORY / "stage.py"
)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("could not load the staging module")
staging = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = staging
_SPEC.loader.exec_module(staging)


def _write_fake_elf(path: Path, *, executable: bool = True) -> None:
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    header[16:18] = (3).to_bytes(2, "little")
    header[18:20] = (62).to_bytes(2, "little")
    path.write_bytes(header)
    path.chmod(0o755 if executable else 0o644)


def _real_core_host() -> Path | None:
    configured = os.environ.get("WOBBEGONG_CORE_HOST")
    candidate = (
        Path(configured)
        if configured is not None
        else staging.WORKSPACE_ROOT / "target" / "debug" / staging.CORE_HOST_NAME
    )
    if candidate.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK):
        return candidate.resolve(strict=True)
    return None


class InternalLinuxStagingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="wobbegong-stage-test-")
        self.root = Path(self._temporary.name).resolve(strict=True)
        self.fake_host = self.root / "synthetic-elf-host"
        _write_fake_elf(self.fake_host)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def _stage(self, name: str = "stage-root", host: Path | None = None) -> Path:
        destination = self.root / name
        staging.stage(destination, host or self.fake_host)
        return destination

    def test_exact_layout_policy_modes_hashes_and_module_allowlist(self) -> None:
        destination = self._stage()
        document = staging.verify_stage(destination, self.fake_host)
        self.assertEqual(document["schema"], staging.MANIFEST_SCHEMA)
        self.assertEqual(document["policy"], staging.POLICY)
        self.assertEqual(
            tuple(
                sorted(
                    Path(str(entry["path"])).name
                    for entry in document["entries"]
                    if str(entry["path"]).startswith(
                        f"usr/lib/wobbegong/{staging.PACKAGE_NAME}/"
                    )
                )
            ),
            tuple(sorted(staging.PYTHON_MODULES)),
        )
        self.assertFalse(any(destination.rglob("*.pyc")))
        self.assertFalse(any(path.name == "__pycache__" for path in destination.rglob("*")))
        self.assertFalse(any("android" in str(path).lower() for path in destination.rglob("*")))
        self.assertFalse(any("apple" in str(path).lower() for path in destination.rglob("*")))

        launcher_link = destination / "usr/bin" / staging.LAUNCHER_NAME
        self.assertTrue(launcher_link.is_symlink())
        self.assertEqual(
            os.readlink(launcher_link), f"../lib/wobbegong/{staging.LAUNCHER_NAME}"
        )
        for path in destination.rglob("*"):
            metadata = path.lstat()
            if not stat.S_ISLNK(metadata.st_mode):
                self.assertFalse(metadata.st_mode & stat.S_IWOTH)

    def test_manifest_is_canonical_and_repeated_staging_is_identical(self) -> None:
        first = self._stage("first")
        second = self._stage("second")
        first_payload = (first / staging.MANIFEST_NAME).read_bytes()
        second_payload = (second / staging.MANIFEST_NAME).read_bytes()
        self.assertEqual(first_payload, second_payload)
        parsed = json.loads(first_payload)
        self.assertEqual(
            first_payload,
            (
                json.dumps(
                    parsed,
                    ensure_ascii=True,
                    separators=(",", ":"),
                    sort_keys=True,
                )
                + "\n"
            ).encode(),
        )

    def test_staged_launcher_ignores_hostile_pythonpath_and_runs_headlessly(self) -> None:
        destination = self._stage()
        launcher = destination / "usr/bin" / staging.LAUNCHER_NAME
        completed = subprocess.run(
            [str(launcher), "--headless-self-test"],
            cwd="/",
            env={
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": "/definitely/not/the/staged/package",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, "")
        self.assertEqual(
            json.loads(completed.stdout),
            {
                "gtk_imported": False,
                "local_synthetic_only": True,
                "moratoria_active": True,
                "passed": True,
                "platform_supported": False,
            },
        )
        # The isolated shebang intentionally ignores PYTHON* variables. A
        # normal root-owned /usr/lib package tree is not writable by its
        # invoking user, while this temporary tree is owned by the test user,
        # so CPython may create bytecode here. Such a runtime mutation must be
        # detected as outside the exact staged payload.
        if any(destination.rglob("*.pyc")):
            with self.assertRaises(staging.StagingError):
                staging.verify_stage(destination, self.fake_host)

    def test_desktop_entry_is_hidden_nonactivatable_and_valid_when_tool_exists(self) -> None:
        destination = self._stage()
        desktop = destination / "usr/share/applications" / staging.DESKTOP_NAME
        text = desktop.read_text(encoding="utf-8")
        self.assertIn("NoDisplay=true\n", text)
        self.assertIn("DBusActivatable=false\n", text)
        self.assertIn("Exec=/usr/lib/wobbegong/wobbegong-linux-spike\n", text)
        self.assertNotIn("Icon=", text)
        self.assertNotIn("MimeType=", text)
        self.assertNotIn("http", text.lower())
        validator = shutil.which("desktop-file-validate")
        if validator is None:
            self.skipTest("desktop-file-validate is not installed")
        completed = subprocess.run(
            [validator, "--no-hints", str(desktop)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            text=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout)

    def test_destination_must_be_fresh_canonical_and_under_allowed_root(self) -> None:
        with self.assertRaises(staging.StagingError):
            staging.stage("relative-stage", self.fake_host)
        with self.assertRaises(staging.StagingError):
            staging.stage("/", self.fake_host)
        with self.assertRaises(staging.StagingError):
            staging.stage(self.root / "missing-parent" / "stage", self.fake_host)
        with self.assertRaises(staging.StagingError):
            staging.stage(self.root / ".." / "escaped-stage", self.fake_host)
        with self.assertRaises(staging.StagingError):
            staging.stage(staging.WORKSPACE_ROOT / "packaging-stage", self.fake_host)

        existing_empty = self.root / "existing-empty"
        existing_empty.mkdir()
        with self.assertRaises(staging.StagingError):
            staging.stage(existing_empty, self.fake_host)

        existing_file = self.root / "existing-file"
        existing_file.write_text("occupied", encoding="utf-8")
        with self.assertRaises(staging.StagingError):
            staging.stage(existing_file, self.fake_host)

        destination_link = self.root / "destination-link"
        destination_link.symlink_to(self.root / "not-created")
        with self.assertRaises(staging.StagingError):
            staging.stage(destination_link, self.fake_host)

    def test_core_host_must_be_absolute_canonical_executable_bounded_elf(self) -> None:
        with self.assertRaises(staging.StagingError):
            staging.stage(self.root / "relative-host-stage", "relative-host")

        non_elf = self.root / "not-elf"
        non_elf.write_bytes(b"x" * 64)
        non_elf.chmod(0o755)
        with self.assertRaises(staging.StagingError):
            staging.stage(self.root / "non-elf-stage", non_elf)

        non_executable = self.root / "non-executable"
        _write_fake_elf(non_executable, executable=False)
        with self.assertRaises(staging.StagingError):
            staging.stage(self.root / "non-executable-stage", non_executable)

        host_link = self.root / "host-link"
        host_link.symlink_to(self.fake_host)
        with self.assertRaises(staging.StagingError):
            staging.stage(self.root / "host-link-stage", host_link)

        oversized = self.root / "oversized-host"
        with oversized.open("wb") as stream:
            stream.truncate(staging.MAX_HOST_BYTES + 1)
        oversized.chmod(0o755)
        with self.assertRaises(staging.StagingError):
            staging.stage(self.root / "oversized-stage", oversized)

    def test_content_mode_missing_extra_and_link_tampering_fail_closed(self) -> None:
        cases: list[tuple[str, object]] = []

        content = self._stage("content")
        module = content / "usr/lib/wobbegong/wobbegong_linux_spike/model.py"
        module.write_bytes(module.read_bytes() + b"\n")
        cases.append(("content", content))

        mode = self._stage("mode")
        (mode / "usr/lib/wobbegong/wobbegong-linux-spike").chmod(0o777)
        cases.append(("mode", mode))

        missing = self._stage("missing")
        (missing / "usr/lib/wobbegong/wobbegong_linux_spike/model.py").unlink()
        cases.append(("missing", missing))

        extra = self._stage("extra")
        (extra / "unexpected").write_text("unexpected", encoding="utf-8")
        cases.append(("extra", extra))

        link = self._stage("link")
        launcher_link = link / "usr/bin/wobbegong-linux-spike"
        launcher_link.unlink()
        launcher_link.symlink_to("/usr/bin/python3")
        cases.append(("link", link))

        for label, destination in cases:
            with self.subTest(label=label):
                with self.assertRaises(staging.StagingError):
                    staging.verify_stage(destination, self.fake_host)

    def test_manifest_policy_duplicate_key_and_hardlink_tampering_fail_closed(self) -> None:
        policy = self._stage("policy")
        manifest = policy / staging.MANIFEST_NAME
        document = json.loads(manifest.read_bytes())
        document["policy"]["distribution_authorized"] = True
        manifest.write_text(
            json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n",
            encoding="utf-8",
        )
        with self.assertRaises(staging.StagingError):
            staging.verify_stage(policy, self.fake_host)

        duplicate = self._stage("duplicate")
        duplicate_manifest = duplicate / staging.MANIFEST_NAME
        payload = duplicate_manifest.read_text(encoding="utf-8")
        duplicate_manifest.write_text(
            payload.replace('{"entries":', '{"schema":"duplicate","entries":', 1),
            encoding="utf-8",
        )
        with self.assertRaises(staging.StagingError):
            staging.verify_stage(duplicate, self.fake_host)

        hardlink = self._stage("hardlink")
        staged_module = hardlink / "usr/lib/wobbegong/wobbegong_linux_spike/model.py"
        outside_link = self.root / "outside-hardlink"
        os.link(staged_module, outside_link)
        with self.assertRaises(staging.StagingError):
            staging.verify_stage(hardlink, self.fake_host)

    def test_cli_reports_exact_nonclaims_and_refuses_reuse(self) -> None:
        destination = self.root / "cli-stage"
        script = _DIRECTORY / "stage.py"
        completed = subprocess.run(
            [
                sys.executable,
                "-I",
                str(script),
                "stage",
                "--core-host",
                str(self.fake_host),
                "--destdir",
                str(destination),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, "")
        self.assertEqual(
            json.loads(completed.stdout),
            {
                "command": "stage",
                "crypto_economic_moratorium": "active",
                "destdir": str(destination),
                "distribution_authorized": False,
                "framework_selected": False,
                "installable_client": False,
                "internal_only": True,
                "platform_supported": False,
                "public_release": False,
                "signed": False,
                "workload_safety_moratorium": "active",
            },
        )
        refused = subprocess.run(
            [
                sys.executable,
                "-I",
                str(script),
                "stage",
                "--core-host",
                str(self.fake_host),
                "--destdir",
                str(destination),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            timeout=10,
        )
        self.assertEqual(refused.returncode, 2)
        self.assertEqual(refused.stdout, "")
        self.assertIn("must not already exist", refused.stderr)

    def test_staged_real_host_full_lifecycle_and_exact_moratoria_when_available(self) -> None:
        real_host = _real_core_host()
        if real_host is None:
            self.skipTest("compiled real core host is not available")
        destination = self._stage("real-host", real_host)
        package_root = destination / "usr/lib/wobbegong"
        staged_host = package_root / staging.CORE_HOST_NAME
        program = """
import json
import sys
sys.path.insert(0, sys.argv[1])
from wobbegong_linux_spike.core_session import CoreSessionError
from wobbegong_linux_spike.core_session_v3 import V3StdioCoreSession
from wobbegong_linux_spike.model import ContributionResource, RoomSelector, SearchTerm
from wobbegong_linux_spike.model_v3 import (
    AttachmentStatus,
    ComposerTemplate,
    SyntheticAttachmentKind,
    SyntheticCompletion,
)

session = V3StdioCoreSession(sys.argv[2], call_timeout_seconds=3.0)
try:
    status = session.service_status()
    assert status.local_only
    assert not status.network_io_available
    assert not status.stable_projection
    assert not status.platform_supported
    created = session.create_profile()
    assert created.profile.locked and created.profile.approval == "pending"
    assert not created.rooms and not created.timeline and not created.contributions
    approved = session.approve_second_device()
    assert approved.profile.locked and approved.profile.approval == "approved"
    unlocked = session.unlock_profile()
    assert not unlocked.profile.locked
    assert len(unlocked.rooms) == 3
    assert len(unlocked.timeline) == 3
    assert unlocked.timeline_total == 10000
    assert len(unlocked.contributions) == 3
    assert all(not setting.enabled for setting in unlocked.contributions)
    selected = session.select_room(RoomSelector.GENERAL)
    assert selected.selector == RoomSelector.GENERAL
    assert selected.title == "Synthetic general" and selected.unread_count == 5
    first_page = session.timeline_page(0, 64)
    assert len(first_page.items) == 64
    assert first_page.items[0].ordinal == 0 and first_page.items[-1].ordinal == 63
    assert first_page.has_more and first_page.next_start == 64
    second_page = session.timeline_page(first_page.next_start, 64)
    assert len(second_page.items) == 64
    assert second_page.items[0].ordinal == 64 and second_page.items[-1].ordinal == 127
    search = session.search_room(SearchTerm.ATTACHMENT, 20)
    assert search.truncated and len(search.items) == 20
    assert search.items[0].ordinal == 1 and search.items[-1].ordinal == 58
    unread = session.mark_room_read()
    assert unread.total_unread == 2
    assert unread.rooms[0].selector == RoomSelector.GENERAL
    assert unread.rooms[0].unread_count == 0
    composer = session.composer_preview(
        ComposerTemplate.ACCESSIBILITY_CHECK,
        (
            SyntheticAttachmentKind.IMAGE_METADATA,
            SyntheticAttachmentKind.DOCUMENT_METADATA,
        ),
    )
    assert composer.room == RoomSelector.GENERAL
    assert composer.template == ComposerTemplate.ACCESSIBILITY_CHECK
    assert len(composer.attachments) == 2
    assert all(item.state.status == AttachmentStatus.QUEUED for item in composer.attachments)
    image = session.start_attachment(
        SyntheticAttachmentKind.IMAGE_METADATA,
        SyntheticCompletion.SUCCEED,
    )
    assert image.state.status == AttachmentStatus.QUEUED
    image = session.advance_attachment()
    assert image.state.progress_basis_points == 2500
    image = session.cancel_attachment()
    assert image.state.status == AttachmentStatus.CANCELLED
    assert image.state.cancellation_reason == "user"
    assert session.get_attachment() == image
    document = session.start_attachment(
        SyntheticAttachmentKind.DOCUMENT_METADATA,
        SyntheticCompletion.RETRYABLE_FAILURE,
    )
    for _ in range(4):
        document = session.advance_attachment()
    assert document.state.status == AttachmentStatus.FAILED
    assert document.state.retryable is True
    document = session.retry_attachment()
    assert document.state.status == AttachmentStatus.QUEUED
    for _ in range(4):
        document = session.advance_attachment()
    assert document.state.status == AttachmentStatus.READY
    assert session.get_attachment() == document
    denied = []
    for resource in ContributionResource:
        try:
            session.verify_contribution_disabled(resource)
        except CoreSessionError as error:
            assert error.code == "MoratoriumActive"
            assert error.safe_message == "Both independent moratoria remain active."
            denied.append(resource.value)
        else:
            raise AssertionError("contribution activation unexpectedly succeeded")
    locked = session.lock_profile()
    assert locked.profile.locked
    assert not locked.rooms and not locked.timeline and not locked.contributions
    try:
        session.get_attachment()
    except CoreSessionError as error:
        assert error.code == "ProfileLocked"
    else:
        raise AssertionError("post-lock attachment access unexpectedly succeeded")
    unlocked_again = session.unlock_profile()
    assert not unlocked_again.profile.locked
    assert unlocked_again.rooms[0].unread_count == 0
    try:
        session.timeline_page(0, 64)
    except CoreSessionError as error:
        assert error.code == "RoomSelectionRequired"
    else:
        raise AssertionError("room selection survived re-unlock")
    session.select_room(RoomSelector.ACCESSIBILITY)
    try:
        session.get_attachment()
    except CoreSessionError as error:
        assert error.code == "AttachmentRequestRequired"
    else:
        raise AssertionError("attachment authority survived re-unlock")
    relocked = session.lock_profile()
    assert relocked.profile.locked
finally:
    session.close()
print(json.dumps({"boundary_v3": True, "denied": denied, "platform_supported": False}, sort_keys=True))
"""
        completed = subprocess.run(
            [sys.executable, "-I", "-c", program, str(package_root), str(staged_host)],
            cwd="/",
            env={
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": "/definitely/not/the/staged/package",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            timeout=15,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            json.loads(completed.stdout),
            {
                "boundary_v3": True,
                "denied": ["storage", "bandwidth", "compute"],
                "platform_supported": False,
            },
        )

        for arguments in (
            (),
            ("--unexpected",),
            ("--stdio-protocol-v1", "extra"),
            ("--stdio-protocol-v2", "extra"),
            ("--stdio-protocol-v3", "extra"),
            ("--stdio-protocol-v3=true",),
        ):
            with self.subTest(arguments=arguments):
                host_result = subprocess.run(
                    [str(staged_host), *arguments],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                    timeout=5,
                )
                self.assertNotEqual(host_result.returncode, 0)
                self.assertEqual(host_result.stdout, b"")
                self.assertEqual(host_result.stderr, b"")

    def test_staged_real_host_has_bounded_elf_staging_evidence_when_available(
        self,
    ) -> None:
        """Record narrow ELF staging evidence, not a package/security claim."""

        real_host = _real_core_host()
        if real_host is None:
            self.skipTest("compiled real core host is not available")
        readelf = shutil.which("readelf")
        if readelf is None:
            self.skipTest("readelf is not installed")
        destination = self._stage("real-host-readelf", real_host)
        staged_host = destination / "usr/lib/wobbegong" / staging.CORE_HOST_NAME

        def inspect(*arguments: str) -> str:
            completed = subprocess.run(
                [readelf, *arguments, str(staged_host)],
                cwd="/",
                env={"LANG": "C", "LC_ALL": "C"},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=5,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr.decode(errors="replace"))
            self.assertLessEqual(len(completed.stdout), 2 * 1024 * 1024)
            self.assertLessEqual(len(completed.stderr), 16 * 1024)
            return completed.stdout.decode("utf-8", errors="strict")

        elf_header = inspect("-hW")
        self.assertRegex(
            elf_header,
            r"(?m)^\s*Type:\s+DYN \(Position-Independent Executable file\)\s*$",
        )

        program_headers = inspect("-lW")
        stack_lines = [
            line for line in program_headers.splitlines() if "GNU_STACK" in line
        ]
        self.assertEqual(len(stack_lines), 1)
        self.assertRegex(stack_lines[0], r"\sRW\s")
        self.assertNotRegex(stack_lines[0], r"\sRWE\s")
        self.assertEqual(program_headers.count("GNU_RELRO"), 1)

        dynamic = inspect("-dW")
        self.assertRegex(dynamic, r"(?m)^.*\(FLAGS\).*BIND_NOW\s*$")
        self.assertRegex(dynamic, r"(?m)^.*\(FLAGS_1\).*\bPIE\b.*$")
        self.assertNotIn("(RPATH)", dynamic)
        self.assertNotIn("(RUNPATH)", dynamic)
        needed = set(re.findall(r"\(NEEDED\).*\[([^\]]+)\]", dynamic))
        allowed_needed = {
            "libc.so.6",
            "libgcc_s.so.1",
            "ld-linux-x86-64.so.2",
            "ld-linux-aarch64.so.1",
            "ld-linux-armhf.so.3",
            "ld-linux.so.2",
            "ld-linux-riscv64-lp64d.so.1",
            "ld64.so.1",
            "ld64.so.2",
        }
        self.assertIn("libc.so.6", needed)
        self.assertTrue(needed)
        self.assertEqual(needed - allowed_needed, set())


if __name__ == "__main__":
    unittest.main()
