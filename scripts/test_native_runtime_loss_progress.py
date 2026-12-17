from __future__ import annotations

import errno
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest import mock

from scripts import run_native_managed_dispatch_tests as harness


HEADER = b"native-runtime-loss-progress-v1\n"
BASELINE = (b"8:0:0000\n", b"8:1:0003\n")


def case_rows(case: int) -> tuple[bytes, ...]:
    masks = (0x0000, 0x01F9, 0x1FF9, 0xFFF9, 0xFFF9,
             0xFFF9, 0xFFF9, 0xFFF9, 0xFFF9, 0xFFF9)
    return tuple(f"{case}:{phase}:{bits:04x}\n".encode("ascii")
                 for phase, bits in enumerate(masks))


ROWS = BASELINE + tuple(row for case in range(8) for row in case_rows(case))


class NativeRuntimeLossProgressTests(unittest.TestCase):
    def root(self, value: str) -> Path:
        root = Path(value).resolve()
        (root / "tests").mkdir(mode=0o700)
        return root

    def write(self, root: Path, body: bytes, *, mode: int = 0o600) -> Path:
        path = root / "tests" / harness.RUNTIME_PROGRESS_NAME
        path.write_bytes(body)
        path.chmod(mode)
        return path

    def assert_invalid(self, body: bytes) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            self.write(root, body)
            self.assertEqual(harness.runtime_loss_progress(root), ("INVALID_V1",))

    def test_contract_constants_are_exact_and_bounded(self) -> None:
        self.assertEqual(harness.RUNTIME_PROGRESS_NAME,
                         "native-managed-runtime-loss.progress")
        self.assertEqual(harness.RUNTIME_PROGRESS_HEADER, HEADER)
        self.assertEqual(harness.RUNTIME_PROGRESS_MAX_BYTES, 1024)
        self.assertTrue(all(len(row) == 9 for row in ROWS))
        self.assertLessEqual(len(HEADER + b"".join(ROWS)),
                             harness.RUNTIME_PROGRESS_MAX_BYTES)

    def test_missing_header_only_and_full_progress(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            self.assertEqual(harness.runtime_loss_progress(root), ("MISSING_V1",))
            self.write(root, HEADER)
            self.assertEqual(harness.runtime_loss_progress(root), ("INVALID_V1",))
            self.write(root, HEADER + b"".join(ROWS))
            self.assertEqual(
                harness.runtime_loss_progress(root),
                ("BASELINE_PHASE_1_BITS_0003",)
                + tuple(f"CASE_{case}_PHASE_9_BITS_fff9" for case in range(8)),
            )

    def test_every_row_boundary_is_a_valid_truncated_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            path = self.write(root, HEADER + ROWS[0])
            for count in range(1, len(ROWS) + 1):
                with self.subTest(rows=count):
                    path.write_bytes(HEADER + b"".join(ROWS[:count]))
                    path.chmod(0o600)
                    expected = [
                        "BASELINE_PHASE_0_BITS_0000"
                        if count == 1 else "BASELINE_PHASE_1_BITS_0003"
                    ]
                    case_rows_seen = max(0, count - len(BASELINE))
                    for case in range(min(8, (case_rows_seen + 9) // 10)):
                        phase = min(9, case_rows_seen - case * 10 - 1)
                        bits = (0x0000, 0x01F9, 0x1FF9, 0xFFF9, 0xFFF9,
                                0xFFF9, 0xFFF9, 0xFFF9, 0xFFF9, 0xFFF9)[phase]
                        expected.append(f"CASE_{case}_PHASE_{phase}_BITS_{bits:04x}")
                    self.assertEqual(harness.runtime_loss_progress(root), tuple(expected))

    def test_rows_refuse_bad_syntax_sequence_and_truncation(self) -> None:
        valid = list(ROWS)
        candidates = [
            b"wrong-header\n" + b"".join(valid),
            HEADER + b"8:0:0000",
            HEADER + b"8:0:0000\r\n",
            HEADER + b"8:0:00000\n",
            HEADER + b"8:0:000g\n",
            HEADER + b"8:0:0000\n8:0:0000\n",
            HEADER + b"8:1:0003\n",
            HEADER + b"8:0:0000\n8:2:0003\n",
            HEADER + b"8:0:0000\n8:1:0003\n0:1:01f9\n",
            HEADER + b"8:0:0000\n8:1:0003\n1:0:0000\n",
            HEADER + b"8:0:0000\n8:1:0003\n0:0:0000\n0:2:1ff9\n",
            HEADER + b"8:0:0000\n8:1:0003\n0:0:0000\n" + b"X",
        ]
        for body in candidates:
            with self.subTest(body=body[-24:]):
                self.assert_invalid(body)

    def test_baseline_bits_are_closed_and_cases_require_exact_baseline(self) -> None:
        for body in (
            HEADER + b"8:0:0001\n",
            HEADER + b"8:0:0000\n8:1:0004\n",
            # Baseline phase-one accepts only the three literal values 0, 1, 3;
            # 000b is not an interpretation of those values as bit positions.
            HEADER + b"8:0:0000\n8:1:000b\n0:0:0000\n",
            HEADER + b"8:0:0000\n8:1:0001\n0:0:0000\n",
        ):
            with self.subTest(body=body[-20:]):
                self.assert_invalid(body)

    def test_case_phase_one_enforces_pending_and_observation_implications(self) -> None:
        prefix = HEADER + b"".join(BASELINE) + b"0:0:0000\n"
        invalid_masks = (
            0x0000,  # no pending outcome
            0x0003,  # two pending outcomes
            0x0004 | 0x0001,  # second pending outcome in addition to bit zero
            0x0011,  # cleanup-running without requester unfinished
            0x0019,  # scan-attempted missing although requester and cleanup are set
            0x0041,  # scan-valid without scan-attempted
            0x0081,  # worker-present without scan-valid
            0x0201,  # phase-two-only bit
        )
        for bits in invalid_masks:
            with self.subTest(bits=f"{bits:04x}"):
                self.assert_invalid(prefix + f"0:1:{bits:04x}\n".encode("ascii"))

    def test_later_phases_preserve_bits_and_final_phases_are_exact(self) -> None:
        prefix = HEADER + b"".join(BASELINE) + case_rows(0)[0] + case_rows(0)[1]
        candidates = (
            prefix + b"0:2:1ff8\n",  # clears a prior bit
            prefix + b"0:2:3ff9\n",  # introduces a phase-three-only bit
            prefix + b"0:2:1ff9\n0:3:fff9\n0:4:7ff9\n",  # clears bit 15
            prefix + b"0:2:1ff9\n0:3:fff9\n0:4:fff9\n0:5:7ff9\n",
            prefix + b"0:2:1ff9\n0:3:fff9\n0:4:fff9\n0:5:ffff\n",
        )
        for body in candidates:
            with self.subTest(body=body[-24:]):
                self.assert_invalid(body)

    def test_genuine_failed_observation_prefixes_remain_diagnostic_not_invalid(self) -> None:
        prefix = HEADER + b"".join(BASELINE) + b"0:0:0000\n"
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            for bits in (0x0001, 0x0002, 0x0004, 0x0009, 0x0039,
                         0x0079, 0x00f9, 0x0102, 0x0104, 0x01fa):
                with self.subTest(bits=bits):
                    self.write(root, prefix + f"0:1:{bits:04x}\n".encode("ascii"))
                    self.assertEqual(harness.runtime_loss_progress(root),
                                     ("BASELINE_PHASE_1_BITS_0003",
                                      f"CASE_0_PHASE_1_BITS_{bits:04x}"))
            self.write(root, prefix + b"0:1:01fa\n0:2:1ffa\n0:3:fffa\n0:4:fffa\n")
            self.assertEqual(harness.runtime_loss_progress(root),
                             ("BASELINE_PHASE_1_BITS_0003", "CASE_0_PHASE_4_BITS_fffa"))
            for bits in (0, 1):
                self.write(root, HEADER + BASELINE[0] + f"8:1:{bits:04x}\n".encode("ascii"))
                self.assertEqual(harness.runtime_loss_progress(root),
                                 (f"BASELINE_PHASE_1_BITS_{bits:04x}",))

    def test_short_reads_are_bounded_and_descriptor_closes_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            self.write(root, HEADER + b"".join(ROWS))
            real_open, real_read = os.open, os.read
            descriptors: list[int] = []

            def opened(*args):
                descriptor = real_open(*args)
                descriptors.append(descriptor)
                return descriptor

            def shortened(descriptor, size):
                self.assertGreater(size, 0)
                self.assertLessEqual(size, 1025)
                return real_read(descriptor, min(3, size))

            with mock.patch.object(harness.os, "open", side_effect=opened), \
                 mock.patch.object(harness.os, "read", side_effect=shortened):
                self.assertEqual(len(harness.runtime_loss_progress(root)), 9)
            with self.assertRaises(OSError):
                os.fstat(descriptors[-1])
            with mock.patch.object(harness.os, "open", side_effect=opened), \
                 mock.patch.object(harness.os, "read", side_effect=OSError(errno.EIO, "private")):
                self.assertEqual(harness.runtime_loss_progress(root), ("UNAVAILABLE_V1",))
            with self.assertRaises(OSError):
                os.fstat(descriptors[-1])

    def test_file_shape_permissions_links_size_and_owner_are_refused(self) -> None:
        body = HEADER + ROWS[0]
        shapes = ("mode", "hardlink", "symlink", "dangling", "directory", "fifo", "oversize")
        for shape in shapes:
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as value:
                root = self.root(value)
                path = root / "tests" / harness.RUNTIME_PROGRESS_NAME
                if shape == "directory":
                    path.mkdir(mode=0o700)
                elif shape == "fifo":
                    os.mkfifo(path, 0o600)
                elif shape in ("symlink", "dangling"):
                    target = root / "target"
                    if shape == "symlink":
                        target.write_bytes(body)
                        target.chmod(0o600)
                    path.symlink_to(target)
                else:
                    self.write(root, b"X" * 1025 if shape == "oversize" else body,
                               mode=0o644 if shape == "mode" else 0o600)
                    if shape == "hardlink":
                        (root / "alias").hardlink_to(path)
                expected = "UNAVAILABLE_V1" if shape in ("symlink", "dangling") else "INVALID_V1"
                self.assertEqual(harness.runtime_loss_progress(root), (expected,))

        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            path = self.write(root, body)
            target = path.stat()
            real_fstat = os.fstat

            def wrong_owner(descriptor: int):
                metadata = real_fstat(descriptor)
                if (metadata.st_dev, metadata.st_ino) == (target.st_dev, target.st_ino):
                    return SimpleNamespace(st_mode=metadata.st_mode, st_uid=os.getuid() + 1,
                                           st_nlink=metadata.st_nlink, st_size=metadata.st_size,
                                           st_dev=metadata.st_dev, st_ino=metadata.st_ino)
                return metadata

            with mock.patch.object(harness.os, "fstat", side_effect=wrong_owner):
                self.assertEqual(harness.runtime_loss_progress(root), ("INVALID_V1",))

    def test_reader_uses_nofollow_nonblock_and_collapses_io_errors(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            self.write(root, HEADER + ROWS[0])
            real_open = os.open
            real_read = os.read
            read_sizes: list[int] = []

            def bounded_open(path, flags, *args, **kwargs):
                self.assertTrue(flags & os.O_NOFOLLOW)
                self.assertTrue(flags & os.O_NONBLOCK)
                return real_open(path, flags, *args, **kwargs)

            def bounded_read(descriptor, size):
                self.assertGreater(size, 0)
                self.assertLessEqual(size, harness.RUNTIME_PROGRESS_MAX_BYTES + 1)
                read_sizes.append(size)
                return real_read(descriptor, size)

            with mock.patch.object(harness.os, "open", side_effect=bounded_open), \
                 mock.patch.object(harness.os, "read", side_effect=bounded_read):
                self.assertEqual(harness.runtime_loss_progress(root),
                                 ("BASELINE_PHASE_0_BITS_0000",))
            self.assertGreaterEqual(len(read_sizes), 1)
            self.assertEqual(read_sizes[0], harness.RUNTIME_PROGRESS_MAX_BYTES + 1)
            for location, error in (("open", OSError(errno.EIO, "private/path\nRUN_OK")),
                                    ("fstat", ValueError("private payload\nRUN_OK"))):
                with self.subTest(error=type(error).__name__, location=location), \
                     mock.patch.object(harness.os, location, side_effect=error), \
                     redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(harness.runtime_loss_progress(root),
                                     ("UNAVAILABLE_V1",))
                self.assertEqual(output.getvalue(), "")

    def test_metadata_change_during_read_is_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            path = self.write(root, HEADER + ROWS[0])
            original = path.stat()
            changed = SimpleNamespace(
                st_mode=original.st_mode,
                st_uid=original.st_uid,
                st_nlink=original.st_nlink,
                st_size=original.st_size + 1,
                st_dev=original.st_dev,
                st_ino=original.st_ino,
                st_mtime_ns=original.st_mtime_ns,
                st_ctime_ns=original.st_ctime_ns,
            )
            with mock.patch.object(harness.os, "fstat", side_effect=[original, changed]):
                self.assertEqual(harness.runtime_loss_progress(root), ("INVALID_V1",))

    def test_report_is_fixed_bounded_and_never_echoes_file_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            self.write(root, HEADER + b"private/path\nNATIVE_MANAGED_DISPATCH_RUN_OK\n")
            output = io.StringIO()
            with redirect_stdout(output):
                harness.report_runtime_loss_progress(root)
            self.assertEqual(
                output.getvalue(),
                "NATIVE_MANAGED_DISPATCH_RUNTIME_LOSS_PROGRESS_INVALID_V1\n",
            )
            self.assertNotIn("private/path", output.getvalue())
            self.write(root, HEADER + b"".join(ROWS))
            output = io.StringIO()
            with redirect_stdout(output):
                harness.report_runtime_loss_progress(root)
            lines = output.getvalue().splitlines()
            self.assertEqual(len(lines), 9)
            self.assertTrue(all(
                line.startswith("NATIVE_MANAGED_DISPATCH_RUNTIME_LOSS_PROGRESS_")
                and len(line) < 96 for line in lines
            ))

    def test_child_inputs_refuses_stale_progress(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            endpoint, worker = root / "endpoint", root / "worker"
            self.write(root, HEADER + ROWS[0])
            with mock.patch.object(harness, "validate_inputs", return_value=(endpoint, worker)), \
                 mock.patch.object(harness.custody, "_validate_child_paths", return_value=True):
                with self.assertRaisesRegex(ValueError, "preexisting evidence refused"):
                    harness.child_inputs(root, endpoint, worker)

    def test_bus_child_refuses_progress_created_before_runtime_stage(self) -> None:
        selectors = (harness.TEST_NAME, harness.INTERRUPTIONS_TEST_NAME,
                     harness.PENDING_TEST_NAME, harness.READINESS_TEST_NAME)
        for injected_after in range(4):
            with self.subTest(injected_after=injected_after), tempfile.TemporaryDirectory() as value:
                root = self.root(value)
                (root / "runtime").mkdir(mode=0o700)
                endpoint, worker = root / "endpoint", root / "worker"
                expected_init = [os.fsencode(arg) for arg in (
                    sys.executable, str(Path(harness.__file__).resolve()),
                    "--namespace-child", str(root), str(endpoint), str(worker),
                )] + [b""]
                daemon, readiness_child = mock.Mock(name="daemon"), mock.Mock(name="readiness")
                daemon.stdin = mock.Mock()
                daemon.poll.return_value = None
                daemon.wait.return_value = 0
                readiness_child.poll.return_value = 0
                launched: list[str] = []

                def stage(command, **_kwargs):
                    selector = command[2]
                    launched.append(selector)
                    if selector == selectors[injected_after]:
                        self.write(root, HEADER + ROWS[0])
                    return mock.Mock(returncode=0)

                def readiness_wait(*_args, **_kwargs):
                    launched.append(harness.READINESS_TEST_NAME)
                    if injected_after == 3:
                        self.write(root, HEADER + ROWS[0])
                    return 0

                popen_results = [daemon, readiness_child] if injected_after == 3 else [daemon]
                with mock.patch.object(harness, "child_inputs"), \
                     mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(expected_init)), \
                     mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                     mock.patch.object(harness.subprocess, "Popen", side_effect=popen_results), \
                     mock.patch.object(harness.subprocess, "run", side_effect=stage), \
                     mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                     mock.patch.object(harness, "evidence", return_value=True), \
                     mock.patch.object(harness, "readiness_preflight"), \
                     mock.patch.object(harness._ManagedReadinessReplacement, "_owned_identity"), \
                     mock.patch.object(harness._ManagedReadinessReplacement, "wait",
                                       side_effect=readiness_wait), \
                     mock.patch.object(harness._ManagedReadinessReplacement, "close"):
                    with self.assertRaisesRegex(ValueError, "preexisting evidence refused"):
                        harness.bus_child(root, endpoint, worker)
                self.assertNotIn(harness.RUNTIME_TEST_NAME, launched)

    def run_main(self, result: int) -> tuple[int, list[str], str, Path]:
        events: list[str] = []
        captured_root: Path | None = None
        endpoint, worker = Path("/private/artifacts/endpoint"), Path("/private/artifacts/worker")

        def validate(*_args):
            events.append("validate")
            return endpoint, worker

        def run(_command, _env):
            nonlocal captured_root
            events.append("run")
            return result

        def report(root):
            nonlocal captured_root
            captured_root = root
            self.assertTrue(root.exists())
            events.append("report")

        def evidence(*_args, **_kwargs):
            events.append("evidence")
            return True

        output = io.StringIO()
        with mock.patch.object(harness, "validate_inputs", side_effect=validate), \
             mock.patch.object(harness, "fixed_tool", return_value=True), \
             mock.patch.object(harness.shutil, "which", return_value="/fixed/tool"), \
             mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_DFL), \
             mock.patch.object(harness.custody, "_write_bus_config"), \
             mock.patch.object(harness, "private_env", return_value={}), \
             mock.patch.object(harness, "namespace_command", return_value=["fixed"]), \
             mock.patch.object(harness.custody, "_run_private_group", side_effect=run), \
             mock.patch.object(harness, "report_runtime_loss_progress", side_effect=report), \
             mock.patch.object(harness, "evidence", side_effect=evidence), \
             redirect_stdout(output):
            status = harness.main([
                "--artifact-dir", "/private/artifacts",
                "--endpoint-sha256", "0" * 64,
                "--worker-sha256", "1" * 64,
            ])
        assert captured_root is not None
        return status, events, output.getvalue(), captured_root

    def test_main_reports_after_terminal_run_before_validation_and_cleanup(self) -> None:
        for result in (0, 1):
            with self.subTest(result=result):
                status, events, output, root = self.run_main(result)
                self.assertEqual(status, result)
                self.assertEqual(events[:4], ["validate", "run", "report", "validate"])
                self.assertFalse(root.exists())
                if result:
                    self.assertNotIn("evidence", events)
                    self.assertIn("NATIVE_MANAGED_DISPATCH_FAILED", output)
                else:
                    self.assertEqual(events.count("evidence"), 13)
                    self.assertIn("NATIVE_MANAGED_DISPATCH_RUN_OK", output)

    def test_diagnostics_cannot_authorize_failure_or_replace_exact_markers(self) -> None:
        status, events, _, _ = self.run_main(1)
        self.assertEqual(status, 1)
        self.assertNotIn("evidence", events)

        calls = 0

        def missing_last(*_args, **_kwargs):
            nonlocal calls
            calls += 1
            return calls < 13

        with mock.patch.object(harness, "validate_inputs",
                               return_value=(Path("/private/a"), Path("/private/w"))), \
             mock.patch.object(harness, "fixed_tool", return_value=True), \
             mock.patch.object(harness.shutil, "which", return_value="/fixed/tool"), \
             mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_DFL), \
             mock.patch.object(harness.custody, "_write_bus_config"), \
             mock.patch.object(harness, "private_env", return_value={}), \
             mock.patch.object(harness, "namespace_command", return_value=["fixed"]), \
             mock.patch.object(harness.custody, "_run_private_group", return_value=0), \
             mock.patch.object(harness, "report_runtime_loss_progress"), \
             mock.patch.object(harness, "evidence", side_effect=missing_last), \
             redirect_stdout(io.StringIO()):
            self.assertEqual(harness.main([
                "--artifact-dir", "/private",
                "--endpoint-sha256", "0" * 64,
                "--worker-sha256", "1" * 64,
            ]), 1)


if __name__ == "__main__":
    unittest.main()
