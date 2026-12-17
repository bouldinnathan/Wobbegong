from __future__ import annotations

import hashlib
import errno
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import run_native_managed_dispatch_tests as harness

FILE_PACKAGE_SELECTOR = (
    "integration_evidence::first_device::native_custody::recovery_tests"
    "::owned_receive_tests::ack_queue_tests::received_ack_tests"
    "::package_tests::native_file_package_roundtrip"
)
FILE_PACKAGE_RECORD = ("native-file-package.ready", b"native-file-package-v1:4:8:6\n")
FILE_PACKAGE_CONTROL = "WOBBEGONG_RUN_NATIVE_FILE_PACKAGE_TEST"
FILE_IO_SELECTOR = (
    "integration_evidence::first_device::native_custody::recovery_tests"
    "::owned_receive_tests::ack_queue_tests::received_ack_tests"
    "::package_tests::physical_tests::native_file_package_io_roundtrip"
)
FILE_IO_RECORD = ("native-file-package-io.ready", b"native-file-package-io-v1:4:8:6\n")
FILE_IO_CONTROL = "WOBBEGONG_RUN_NATIVE_FILE_IO_TEST"
FILE_INTENT_SELECTOR = (
    "integration_evidence::first_device::native_custody::recovery_tests"
    "::owned_receive_tests::ack_queue_tests::carrier_dispatch_tests"
    "::managed_tests::persisted_tests::native_file_export_intent_roundtrip"
)
FILE_INTENT_RECORD = ("native-file-export-intent.ready", b"native-file-export-intent-v1:4:8:8\n")
FILE_INTENT_CONTROL = "WOBBEGONG_RUN_NATIVE_FILE_EXPORT_INTENT_TEST"
FILE_CRASH_SELECTOR = (
    "integration_evidence::first_device::native_custody::recovery_tests"
    "::owned_receive_tests::ack_queue_tests::carrier_dispatch_tests"
    "::managed_tests::persisted_tests::crash_tests::native_prepared_file_crash_roundtrip"
)
FILE_CRASH_RECORD = (
    "native-prepared-file-crashes.ready",
    b"native-prepared-file-crashes-v1:8:8:8\n",
)
FILE_CRASH_CONTROL = "WOBBEGONG_RUN_NATIVE_PREPARED_FILE_CRASH_TEST"
FILE_LOSS_SELECTOR = (
    "integration_evidence::first_device::native_custody::recovery_tests"
    "::owned_receive_tests::ack_queue_tests::carrier_dispatch_tests"
    "::managed_tests::persisted_tests::crash_tests::loss_tests"
    "::native_prepared_file_loss_roundtrip"
)
FILE_LOSS_RECORD = (
    "native-prepared-file-loss.ready",
    b"native-prepared-file-loss-v1:40:32\n",
)
FILE_LOSS_CONTROL = "WOBBEGONG_RUN_NATIVE_PREPARED_FILE_LOSS_TEST"
FILE_REJECTION_SELECTOR = (
    "integration_evidence::first_device::native_custody::recovery_tests"
    "::owned_receive_tests::ack_queue_tests::received_ack_tests"
    "::package_tests::physical_tests::rejection_tests::native_file_package_rejections"
)
FILE_REJECTION_RECORD = (
    "native-file-package-rejection.ready",
    b"native-file-package-rejection-v1:48:52:4\n",
)
FILE_REJECTION_CONTROL = "WOBBEGONG_RUN_NATIVE_FILE_REJECTION_TEST"
FILE_READINESS_SELECTOR = (
    "integration_evidence::first_device::native_custody::recovery_tests"
    "::owned_receive_tests::ack_queue_tests::received_ack_tests"
    "::package_tests::physical_tests::readiness_tests::native_file_readiness_deadlines"
)
FILE_READINESS_RECORD = (
    "native-file-readiness-deadline.ready",
    b"native-file-readiness-deadline-v1:20:8:4:32\n",
)
FILE_READINESS_CONTROL = "WOBBEGONG_RUN_NATIVE_FILE_READINESS_TEST"


class ManagedDispatchHarnessTests(unittest.TestCase):
    @staticmethod
    def elf(path: Path, size: int = 128) -> str:
        path.write_bytes(b"\x7fELF\x02\x01\x01" + bytes(size - 7))
        path.chmod(0o700)
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def root(self, temporary: str) -> Path:
        root = Path(temporary).resolve()
        (root / "tests").mkdir(mode=0o700)
        return root

    def test_validate_artifact_accepts_exact_private_elf(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            path = Path(value) / "worker"
            digest = self.elf(path)
            self.assertEqual(harness.validate_artifact(path, digest), path)

    def test_validate_artifact_rejects_path_identity_shape_and_digest(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            path = root / "worker"
            digest = self.elf(path)
            for candidate, expected in (
                (Path("relative-worker"), digest),
                (path, "00" * 32),
                (path, None),
                (path, "a" * 63),
                (path, "G" * 64),
                (path, "a" * 64 + "\n"),
            ):
                with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                    harness.validate_artifact(candidate, expected)
            path.chmod(0o755)
            with self.assertRaises(ValueError):
                harness.validate_artifact(path, digest)
            path.chmod(0o700)
            with mock.patch.object(harness.os, "getuid", return_value=os.getuid() + 1):
                with self.assertRaises(ValueError):
                    harness.validate_artifact(path, digest)
            link = root / "link"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                harness.validate_artifact(link, digest)
            hardlink = root / "hardlink"
            hardlink.hardlink_to(path)
            with self.assertRaises(ValueError):
                harness.validate_artifact(path, digest)

            fifo = root / "fifo"
            os.mkfifo(fifo, 0o700)
            with self.assertRaises(ValueError):
                harness.validate_artifact(fifo, digest)

    def test_validate_artifact_rejects_non_elf_short_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            bad = root / "bad"
            bad.write_bytes(b"not an ELF" + bytes(100))
            bad.chmod(0o700)
            with self.assertRaises(ValueError):
                harness.validate_artifact(bad, hashlib.sha256(bad.read_bytes()).hexdigest())
            short = root / "short"
            short.write_bytes(b"\x7fELF")
            short.chmod(0o700)
            with self.assertRaises(ValueError):
                harness.validate_artifact(short, hashlib.sha256(short.read_bytes()).hexdigest())
            huge = root / "huge"
            with huge.open("wb") as stream:
                stream.truncate(64 * 1024 * 1024 + 1)
            huge.chmod(0o700)
            with self.assertRaises(ValueError):
                harness.validate_artifact(huge, "00" * 32)

    def test_validate_inputs_requires_private_directory_and_fixed_names(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            root.chmod(0o700)
            endpoint = root / "endpoint-managed-tests"
            worker = root / "carrier-worker"
            endpoint_digest = self.elf(endpoint)
            worker_digest = self.elf(worker)
            self.assertEqual(
                harness.validate_inputs(root, endpoint_digest, worker_digest),
                (endpoint, worker),
            )
            (root / "extra").write_bytes(b"x")
            with self.assertRaises(ValueError):
                harness.validate_inputs(root, endpoint_digest, worker_digest)

    def test_private_environment_scrubs_all_managed_dispatch_controls(self) -> None:
        with tempfile.TemporaryDirectory() as value, mock.patch.dict(
            os.environ,
            {
                "WOBBEGONG_RUN_NATIVE_RECOVERY_TEST": "ambient",
                "WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST": "ambient",
                "WOBBEGONG_PROXY_WORKER_ARTIFACT": "ambient",
                "WOBBEGONG_PROXY_CANARY_ARTIFACT": "ambient",
                "WOBBEGONG_CUSTODY_ROOT": "ambient",
                "WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST": "ambient",
                FILE_PACKAGE_CONTROL: "ambient",
                FILE_IO_CONTROL: "ambient",
                FILE_INTENT_CONTROL: "ambient",
                FILE_CRASH_CONTROL: "ambient",
                FILE_LOSS_CONTROL: "ambient",
                FILE_REJECTION_CONTROL: "ambient",
                FILE_READINESS_CONTROL: "ambient",
                "WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_WORKER": "ambient",
                "WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_INDEX": "ambient",
            },
            clear=False,
        ):
            env = harness.private_env(Path(value).resolve())
            for key in env:
                if key.startswith("WOBBEGONG_"):
                    self.assertNotIn(key, {
                        "WOBBEGONG_RUN_NATIVE_RECOVERY_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST",
                        "WOBBEGONG_PROXY_WORKER_ARTIFACT",
                        "WOBBEGONG_PROXY_CANARY_ARTIFACT",
                        "WOBBEGONG_CUSTODY_ROOT",
                        "WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST",
                        FILE_PACKAGE_CONTROL,
                        FILE_IO_CONTROL,
                        FILE_INTENT_CONTROL,
                        FILE_CRASH_CONTROL,
                        FILE_LOSS_CONTROL,
                        FILE_REJECTION_CONTROL,
                        FILE_READINESS_CONTROL,
                        "WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_WORKER",
                        "WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_INDEX",
                    })

    def test_test_environment_adds_only_selected_controls(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            worker = root / "carrier-worker"
            env = harness.test_environment(root, worker)
            self.assertEqual(env["WOBBEGONG_RUN_NATIVE_RECOVERY_TEST"], "1")
            self.assertEqual(env["WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST"], "1")
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST", env)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST", env)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST", env)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST", env)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST", env)
            self.assertNotIn(FILE_PACKAGE_CONTROL, env)
            self.assertNotIn(FILE_IO_CONTROL, env)
            self.assertNotIn(FILE_INTENT_CONTROL, env)
            self.assertNotIn(FILE_CRASH_CONTROL, env)
            self.assertNotIn(FILE_LOSS_CONTROL, env)
            self.assertNotIn(FILE_REJECTION_CONTROL, env)
            self.assertNotIn(FILE_READINESS_CONTROL, env)
            self.assertEqual(env["WOBBEGONG_PROXY_WORKER_ARTIFACT"], str(worker))

    def test_evidence_requires_exact_private_marker(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            marker = root / "tests" / harness.MARKER_NAME
            marker.write_bytes(harness.MARKER_PAYLOAD)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root))
            for content in (b"", b"native-managed-dispatch-v1:4:8\n",
                            b"native-managed-dispatch-v2:4:8:7\n",
                            harness.MARKER_PAYLOAD + b"stale"):
                marker.write_bytes(content)
                with self.subTest(content=content):
                    self.assertFalse(harness.evidence(root))
            marker.write_bytes(harness.MARKER_PAYLOAD)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root))
            marker.chmod(0o600)
            hardlink = root / "hardlink"
            hardlink.hardlink_to(marker)
            self.assertFalse(harness.evidence(root))
            hardlink.unlink()
            marker.unlink()
            marker.symlink_to(root / "missing")
            self.assertFalse(harness.evidence(root))

    def test_interruption_evidence_has_independent_exact_marker(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            marker = root / "tests" / harness.INTERRUPTIONS_MARKER_NAME
            marker.write_bytes(harness.INTERRUPTIONS_MARKER_PAYLOAD)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, interruptions=True))
            self.assertFalse(harness.evidence(root))
            marker.write_bytes(harness.INTERRUPTIONS_MARKER_PAYLOAD + b"stale")
            self.assertFalse(harness.evidence(root, interruptions=True))
            marker.write_bytes(harness.INTERRUPTIONS_MARKER_PAYLOAD)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, interruptions=True))
            marker.unlink()
            marker.symlink_to(root / "missing")
            self.assertFalse(harness.evidence(root, interruptions=True))
            marker.unlink()
            target = root / "target"
            target.write_bytes(harness.INTERRUPTIONS_MARKER_PAYLOAD)
            target.chmod(0o600)
            marker.hardlink_to(target)
            self.assertFalse(harness.evidence(root, interruptions=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, interruptions=True))

    def test_fixed_marker_contract_literals(self) -> None:
        self.assertEqual(harness.MARKER_NAME, "native-managed-dispatch.ready")
        self.assertEqual(harness.MARKER_PAYLOAD, b"native-managed-dispatch-v2:4:8:8\n")
        self.assertEqual(
            harness.TEST_NAME,
            "integration_evidence::first_device::native_custody::recovery_tests"
            "::owned_receive_tests::ack_queue_tests::carrier_dispatch_tests"
            "::managed_tests::native_managed_dispatch_custody_roundtrip",
        )
        self.assertEqual(
            harness.INTERRUPTIONS_TEST_NAME,
            "integration_evidence::first_device::native_custody::recovery_tests"
            "::owned_receive_tests::ack_queue_tests::carrier_dispatch_tests"
            "::managed_tests::interruption_tests::native_managed_dispatch_interruption_cuts",
        )
        self.assertEqual(harness.INTERRUPTIONS_MARKER_NAME, "native-managed-interruptions.ready")
        self.assertEqual(
            harness.INTERRUPTIONS_MARKER_PAYLOAD,
            b"native-managed-interruptions-v1:32\n",
        )
        self.assertEqual(harness.PENDING_TEST_NAME,
                         harness.INTERRUPTIONS_TEST_NAME.rsplit("::", 1)[0]
                         + "::native_managed_dispatch_pending_ipc")
        self.assertEqual(harness.PENDING_MARKER_NAME, "native-managed-pending-ipc.ready")
        self.assertEqual(harness.PENDING_MARKER_PAYLOAD, b"native-managed-pending-ipc-v1:8\n")
        self.assertEqual(harness.READINESS_TEST_NAME,
                         harness.TEST_NAME.rsplit("::", 1)[0]
                         + "::readiness_tests::native_managed_readiness_replacement")
        self.assertEqual(harness.READINESS_MARKER_NAME, "native-managed-readiness.ready")
        self.assertEqual(harness.READINESS_MARKER_PAYLOAD, b"native-managed-readiness-v1:4\n")
        self.assertEqual(harness.RUNTIME_TEST_NAME,
                         harness.TEST_NAME.rsplit("::", 1)[0]
                         + "::runtime_loss_tests::native_managed_runtime_loss")
        self.assertEqual(harness.RUNTIME_MARKER_NAME, "native-managed-runtime-loss.ready")
        self.assertEqual(harness.RUNTIME_MARKER_PAYLOAD, b"native-managed-runtime-loss-v1:8\n")
        self.assertEqual(
            harness.FILE_IMPORT_TEST_NAME,
            harness.custody.ENDPOINT_RECOVERY_TEST
            + "::owned_receive_tests::ack_queue_tests::received_ack_tests"
            "::file_import_tests::native_file_import_roundtrip",
        )
        self.assertEqual(harness.FILE_IMPORT_MARKER_NAME, "native-file-import.ready")
        self.assertEqual(harness.FILE_IMPORT_MARKER_PAYLOAD, b"native-file-import-v1:4:8:4\n")
        self.assertEqual(harness.FILE_IMPORT_TIMEOUT, 5 * 60)
        self.assertEqual(harness.FILE_PACKAGE_TEST_NAME, FILE_PACKAGE_SELECTOR)
        self.assertEqual((harness.FILE_PACKAGE_MARKER_NAME, harness.FILE_PACKAGE_MARKER_PAYLOAD),
                         FILE_PACKAGE_RECORD)
        self.assertEqual(harness.FILE_PACKAGE_TIMEOUT, 5 * 60)
        self.assertEqual(harness.FILE_IO_TEST_NAME, FILE_IO_SELECTOR)
        self.assertEqual((harness.FILE_IO_MARKER_NAME, harness.FILE_IO_MARKER_PAYLOAD),
                         FILE_IO_RECORD)
        self.assertEqual(harness.FILE_IO_TIMEOUT, 5 * 60)
        self.assertEqual(harness.FILE_INTENT_TEST_NAME, FILE_INTENT_SELECTOR)
        self.assertEqual((harness.FILE_INTENT_MARKER_NAME, harness.FILE_INTENT_MARKER_PAYLOAD),
                         FILE_INTENT_RECORD)
        self.assertEqual(harness.FILE_INTENT_TIMEOUT, 360)
        self.assertEqual(harness.FILE_CRASH_TEST_NAME, FILE_CRASH_SELECTOR)
        self.assertEqual((harness.FILE_CRASH_MARKER_NAME, harness.FILE_CRASH_MARKER_PAYLOAD),
                         FILE_CRASH_RECORD)
        self.assertEqual(harness.FILE_CRASH_TIMEOUT, 360)
        self.assertEqual(harness.FILE_LOSS_TEST_NAME, FILE_LOSS_SELECTOR)
        self.assertEqual((harness.FILE_LOSS_MARKER_NAME, harness.FILE_LOSS_MARKER_PAYLOAD),
                         FILE_LOSS_RECORD)
        self.assertEqual(harness.FILE_LOSS_TIMEOUT, 360)
        self.assertEqual(harness.FILE_REJECTION_TEST_NAME, FILE_REJECTION_SELECTOR)
        self.assertEqual(
            (harness.FILE_REJECTION_MARKER_NAME, harness.FILE_REJECTION_MARKER_PAYLOAD),
            FILE_REJECTION_RECORD,
        )
        self.assertEqual(harness.FILE_REJECTION_TIMEOUT, 360)
        self.assertEqual(harness.FILE_READINESS_TEST_NAME, FILE_READINESS_SELECTOR)
        self.assertEqual(
            (harness.FILE_READINESS_MARKER_NAME, harness.FILE_READINESS_MARKER_PAYLOAD),
            FILE_READINESS_RECORD,
        )
        self.assertEqual(harness.FILE_READINESS_TIMEOUT, 360)
        self.assertEqual(harness.RUN_TIMEOUT,
                         2 * harness.STAGE_TIMEOUT + harness.PENDING_TIMEOUT
                         + harness.READINESS_TIMEOUT + harness.RUNTIME_TIMEOUT
                         + harness.FILE_IMPORT_TIMEOUT + harness.FILE_PACKAGE_TIMEOUT
                         + harness.FILE_IO_TIMEOUT + harness.FILE_INTENT_TIMEOUT
                         + harness.FILE_CRASH_TIMEOUT + harness.FILE_LOSS_TIMEOUT
                         + harness.FILE_REJECTION_TIMEOUT + harness.FILE_READINESS_TIMEOUT + 60)
        self.assertEqual(harness.RUN_TIMEOUT, 77 * 60)

    def test_stage_contract_rejects_conflicts_and_selects_pending(self) -> None:
        with self.assertRaises(ValueError):
            harness.stage_contract(interruptions=True, pending=True)
        with self.assertRaises(ValueError):
            harness.stage_contract(interruptions=1)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            harness.stage_contract(pending=0)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            harness.stage_contract(readiness=1)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            harness.stage_contract(readiness=True, pending=True)
        with self.assertRaises(ValueError):
            harness.stage_contract(runtime_loss=1)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            harness.stage_contract(runtime_loss=True, readiness=True)
        with self.assertRaises(ValueError):
            harness.stage_contract(file_import=1)  # type: ignore[arg-type]
        for mode in ("interruptions", "pending", "readiness", "runtime_loss", "file_package",
                     "file_io", "file_intent", "file_crash", "file_loss", "file_rejection",
                     "file_readiness"):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                harness.stage_contract(file_import=True, **{mode: True})
        name, payload, key = harness.stage_contract(pending=True)
        self.assertEqual((name, payload, key), (harness.PENDING_MARKER_NAME,
                                                harness.PENDING_MARKER_PAYLOAD,
                                                "WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST"))
        self.assertEqual(
            harness.stage_contract(file_import=True),
            (harness.FILE_IMPORT_MARKER_NAME, harness.FILE_IMPORT_MARKER_PAYLOAD,
             "WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST"),
        )
        self.assertEqual(harness.stage_contract(file_package=True),
                         (*FILE_PACKAGE_RECORD, FILE_PACKAGE_CONTROL))
        self.assertEqual(harness.stage_contract(file_io=True),
                         (*FILE_IO_RECORD, FILE_IO_CONTROL))
        self.assertEqual(harness.stage_contract(file_intent=True),
                         (*FILE_INTENT_RECORD, FILE_INTENT_CONTROL))
        self.assertEqual(harness.stage_contract(file_crash=True),
                         (*FILE_CRASH_RECORD, FILE_CRASH_CONTROL))
        self.assertEqual(harness.stage_contract(file_loss=True),
                         (*FILE_LOSS_RECORD, FILE_LOSS_CONTROL))
        self.assertEqual(harness.stage_contract(file_rejection=True),
                         (*FILE_REJECTION_RECORD, FILE_REJECTION_CONTROL))
        self.assertEqual(harness.stage_contract(file_readiness=True),
                         (*FILE_READINESS_RECORD, FILE_READINESS_CONTROL))

    def test_test_environments_use_disjoint_stage_controls(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            worker = root / "carrier-worker"
            normal = harness.test_environment(root, worker)
            interruptions = harness.test_environment(root, worker, interruptions=True)
            pending = harness.test_environment(root, worker, pending=True)
            self.assertEqual(normal["WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST"], "1")
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST", normal)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST", normal)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST", normal)
            self.assertEqual(interruptions["WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST"], "1")
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST", interruptions)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST", interruptions)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST", interruptions)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST", interruptions)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST", interruptions)
            self.assertEqual(pending["WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST"], "1")
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST", pending)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST", pending)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST", pending)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST", pending)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST", pending)
            readiness = harness.test_environment(root, worker, readiness=True)
            self.assertEqual(readiness["WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST"], "1")
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST", readiness)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST", readiness)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST", readiness)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST", readiness)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST", readiness)
            runtime = harness.test_environment(root, worker, runtime_loss=True)
            self.assertEqual(runtime["WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST"], "1")
            for key in ("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST",
                        "WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST"):
                self.assertNotIn(key, runtime)
            file_import = harness.test_environment(root, worker, file_import=True)
            self.assertEqual(file_import["WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST"], "1")
            for key in ("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST"):
                self.assertNotIn(key, file_import)
            self.assertEqual(normal["WOBBEGONG_PROXY_WORKER_ARTIFACT"], str(worker))
            self.assertEqual(interruptions["WOBBEGONG_PROXY_WORKER_ARTIFACT"], str(worker))
            for environment in (normal, interruptions, pending, readiness, runtime, file_import):
                self.assertNotIn(FILE_PACKAGE_CONTROL, environment)
                self.assertNotIn(FILE_IO_CONTROL, environment)

    def test_pending_evidence_is_independent_and_exact(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            marker = root / "tests" / harness.PENDING_MARKER_NAME
            marker.write_bytes(harness.PENDING_MARKER_PAYLOAD)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, pending=True))
            self.assertFalse(harness.evidence(root))
            marker.write_bytes(harness.PENDING_MARKER_PAYLOAD + b"stale")
            self.assertFalse(harness.evidence(root, pending=True))
            marker.write_bytes(harness.PENDING_MARKER_PAYLOAD)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, pending=True))
            marker.unlink()
            marker.symlink_to(root / "missing")
            self.assertFalse(harness.evidence(root, pending=True))
            marker.unlink()
            target = root / "target"
            target.write_bytes(harness.PENDING_MARKER_PAYLOAD)
            target.chmod(0o600)
            marker.hardlink_to(target)
            self.assertFalse(harness.evidence(root, pending=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, pending=True))

    def test_readiness_evidence_requires_marker_and_all_four_exact_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            marker = root / "tests" / harness.READINESS_MARKER_NAME
            marker.write_bytes(harness.READINESS_MARKER_PAYLOAD)
            marker.chmod(0o600)
            self.assertFalse(harness.evidence(root, readiness=True))
            marker.write_bytes(b"wrong")
            self.assertFalse(harness.evidence(root, readiness=True))
            marker.write_bytes(harness.READINESS_MARKER_PAYLOAD)
            for index, (request, ack) in enumerate(zip(
                    harness._ManagedReadinessReplacement.REQUESTS,
                    harness._ManagedReadinessReplacement.ACKS)):
                for suffix, payload in (("request", request), ("ready", ack)):
                    path = root / "tests" / f"service-restart-{index}.{suffix}"
                    path.write_bytes(payload)
                    path.chmod(0o600)
            self.assertTrue(harness.evidence(root, readiness=True))
            marker.write_bytes(b"wrong")
            self.assertFalse(harness.evidence(root, readiness=True))
            marker.write_bytes(harness.READINESS_MARKER_PAYLOAD)
            for index in range(4):
                bad = root / "tests" / f"service-restart-{index}.ready"
                expected = harness._ManagedReadinessReplacement.ACKS[index]
                bad.write_bytes(b"wrong")
                self.assertFalse(harness.evidence(root, readiness=True))
                bad.write_bytes(expected)
                alias = root / "tests" / f"alias-{index}"
                alias.hardlink_to(bad)
                self.assertFalse(harness.evidence(root, readiness=True))
                alias.unlink()
                bad.write_bytes(expected)
            for index in range(4):
                bad = root / "tests" / f"service-restart-{index}.request"
                expected = harness._ManagedReadinessReplacement.REQUESTS[index]
                bad.write_bytes(b"wrong")
                self.assertFalse(harness.evidence(root, readiness=True))
                bad.write_bytes(expected)
                alias = root / "tests" / f"request-alias-{index}"
                alias.hardlink_to(bad)
                self.assertFalse(harness.evidence(root, readiness=True))
                alias.unlink()
                self.assertTrue(harness.evidence(root, readiness=True))

    def test_readiness_preflight_rejects_all_stale_records_and_controls(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            for index in range(4):
                for suffix in ("request", "ready", "pending"):
                    path = root / "tests" / f"service-restart-{index}.{suffix}"
                    path.write_bytes(b"x")
                    with self.subTest(index=index, suffix=suffix):
                        with self.assertRaises(ValueError):
                            harness.readiness_preflight(root)
                    path.unlink()
            for index in range(4):
                control = root / "runtime" / f"kr-{index}"
                control.parent.mkdir(exist_ok=True)
                control.write_bytes(b"x")
                with self.assertRaises(ValueError):
                    harness.readiness_preflight(root)
                control.unlink()
            with mock.patch.object(harness.custody, "_control_socket_path_fits", return_value=False):
                with self.assertRaises(ValueError):
                    harness.readiness_preflight(root)

    def test_failure_diagnostics_never_echo_untrusted_exception_text(self) -> None:
        for error, expected in (
            (ValueError("private service unavailable"), "SERVICE_UNAVAILABLE"),
            (ValueError("private control refused"), "CONTROL_REFUSED"),
            (ValueError("synthetic-private-content"), "INVALID"),
            (ValueError("private service unavailable", "synthetic-private-content"), "UNKNOWN"),
            (OSError(errno.EPERM, "synthetic-private-content"), "PERMISSION"),
            (OSError(12345, "synthetic-private-content"), "OS_ERROR"),
            (harness.subprocess.TimeoutExpired("synthetic-private-content", 1), "TIMEOUT"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(harness.failure_detail(error), expected)

    def test_namespace_command_is_fixed_and_contains_no_arbitrary_command(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            endpoint = root / "endpoint-managed-tests"
            worker = root / "carrier-worker"
            command = harness.namespace_command(root, endpoint, worker)
            self.assertEqual(
                command,
                [
                    "/usr/bin/unshare",
                    "--user",
                    "--map-current-user",
                    "--mount",
                    "--propagation",
                    "private",
                    "--pid",
                    "--fork",
                    "--kill-child",
                    "--mount-proc",
                    "--",
                    sys.executable,
                    str(Path(harness.__file__).resolve()),
                    "--namespace-child",
                    str(root),
                    str(endpoint),
                    str(worker),
                ],
            )
            self.assertNotIn("sh", command)
            self.assertNotIn("-c", command)

    def test_stale_exact_marker_refuses_before_any_child_launch(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            endpoint = root / "endpoint-managed-tests"
            worker = root / "carrier-worker"
            endpoint.write_bytes(b"endpoint")
            worker.write_bytes(b"worker")
            marker = root / "tests" / harness.MARKER_NAME
            marker.write_bytes(harness.MARKER_PAYLOAD)
            marker.chmod(0o600)
            with mock.patch.dict(
                os.environ,
                {
                    "WOBBEGONG_MANAGED_ENDPOINT_SHA256": "00" * 32,
                    "WOBBEGONG_MANAGED_WORKER_SHA256": "11" * 32,
                },
                clear=False,
            ), mock.patch.object(harness, "validate_inputs", return_value=(endpoint, worker)), \
                mock.patch.object(harness.custody, "_validate_child_paths", return_value=True), \
                mock.patch.object(harness.subprocess, "Popen") as popen:
                with self.assertRaises(ValueError):
                    harness.child_inputs(root, endpoint, worker)
                popen.assert_not_called()
                marker.unlink()
                interruption = root / "tests" / harness.INTERRUPTIONS_MARKER_NAME
                interruption.write_bytes(harness.INTERRUPTIONS_MARKER_PAYLOAD)
                interruption.chmod(0o600)
                with self.assertRaises(ValueError):
                    harness.child_inputs(root, endpoint, worker)
                interruption.unlink()
                pending = root / "tests" / harness.PENDING_MARKER_NAME
                pending.write_bytes(harness.PENDING_MARKER_PAYLOAD)
                pending.chmod(0o600)
                with self.assertRaises(ValueError):
                    harness.child_inputs(root, endpoint, worker)
                pending.unlink()
                for name, payload in ((harness.READINESS_MARKER_NAME, harness.READINESS_MARKER_PAYLOAD),
                                      (harness.RUNTIME_MARKER_NAME, harness.RUNTIME_MARKER_PAYLOAD),
                                      (harness.FILE_IMPORT_MARKER_NAME,
                                       harness.FILE_IMPORT_MARKER_PAYLOAD),
                                      FILE_PACKAGE_RECORD, FILE_IO_RECORD, FILE_INTENT_RECORD,
                                      FILE_CRASH_RECORD, FILE_LOSS_RECORD, FILE_REJECTION_RECORD,
                                      FILE_READINESS_RECORD):
                    record = root / "tests" / name
                    record.write_bytes(payload)
                    record.chmod(0o600)
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        harness.child_inputs(root, endpoint, worker)
                    record.unlink()
                popen.assert_not_called()

    def test_zero_exit_without_marker_or_failed_child_never_passes(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            artifact_dir = root / "artifacts"
            artifact_dir.mkdir(mode=0o700)
            endpoint = artifact_dir / "endpoint-managed-tests"
            worker = artifact_dir / "carrier-worker"
            args = ["--artifact-dir", str(artifact_dir), "--endpoint-sha256", "00" * 32,
                    "--worker-sha256", "11" * 32]
            patches = [
                mock.patch.object(harness, "validate_inputs", return_value=(endpoint, worker)),
                mock.patch.object(harness, "fixed_tool", return_value=True),
                mock.patch.object(harness.shutil, "which", return_value="/fixed/tool"),
                mock.patch.object(harness, "evidence", return_value=False),
                mock.patch.object(harness.custody, "_run_private_group", return_value=0),
            ]
            with mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_DFL):
                for patcher in patches:
                    patcher.start()
                try:
                    self.assertEqual(harness.main(args), 1)
                finally:
                    for patcher in reversed(patches):
                        patcher.stop()

            patches[-2] = mock.patch.object(harness, "evidence", return_value=True)
            patches[-1] = mock.patch.object(harness.custody, "_run_private_group", return_value=1)
            with mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_DFL):
                for patcher in patches:
                    patcher.start()
                try:
                    self.assertEqual(harness.main(args), 1)
                finally:
                    for patcher in reversed(patches):
                        patcher.stop()

    def test_namespace_zero_exit_refuses_previous_twelve_marker_set(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            artifact_dir = root / "artifacts"
            artifact_dir.mkdir(mode=0o700)
            endpoint = artifact_dir / "endpoint-managed-tests"
            worker = artifact_dir / "carrier-worker"
            args = ["--artifact-dir", str(artifact_dir), "--endpoint-sha256", "00" * 32,
                    "--worker-sha256", "11" * 32]
            with mock.patch.object(harness, "validate_inputs", return_value=(endpoint, worker)), \
                mock.patch.object(harness, "fixed_tool", return_value=True), \
                mock.patch.object(harness.shutil, "which", return_value="/fixed/tool"), \
                mock.patch.object(harness.custody, "_run_private_group", return_value=0), \
                mock.patch.object(harness, "evidence",
                                  side_effect=[True] * 12 + [False]) as evidence, \
                mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_DFL):
                self.assertEqual(harness.main(args), 1)
            self.assertEqual([call.kwargs for call in evidence.call_args_list], [
                {}, {"interruptions": True}, {"pending": True}, {"readiness": True},
                {"runtime_loss": True}, {"file_import": True}, {"file_package": True},
                {"file_io": True}, {"file_intent": True}, {"file_crash": True},
                {"file_loss": True},
                {"file_rejection": True},
                {"file_readiness": True},
            ])

    def test_namespace_zero_exit_accepts_all_thirteen_exact_markers(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            artifact_dir = Path(value).resolve() / "artifacts"
            artifact_dir.mkdir(mode=0o700)
            endpoint = artifact_dir / "endpoint-managed-tests"
            worker = artifact_dir / "carrier-worker"
            args = ["--artifact-dir", str(artifact_dir), "--endpoint-sha256", "00" * 32,
                    "--worker-sha256", "11" * 32]
            with mock.patch.object(harness, "validate_inputs", return_value=(endpoint, worker)), \
                mock.patch.object(harness, "fixed_tool", return_value=True), \
                mock.patch.object(harness.shutil, "which", return_value="/fixed/tool"), \
                mock.patch.object(harness.custody, "_run_private_group", return_value=0), \
                mock.patch.object(harness, "evidence", return_value=True) as evidence, \
                mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_DFL):
                self.assertEqual(harness.main(args), 0)
            self.assertEqual([call.kwargs for call in evidence.call_args_list], [
                {}, {"interruptions": True}, {"pending": True}, {"readiness": True},
                {"runtime_loss": True}, {"file_import": True}, {"file_package": True},
                {"file_io": True}, {"file_intent": True}, {"file_crash": True},
                {"file_loss": True},
                {"file_rejection": True},
                {"file_readiness": True},
            ])

    def test_bus_child_stage_failures_and_missing_marker_fail(self) -> None:
        for statuses, evidence_values in (((0, 1, 0), (True, True, True)),
                                          ((0, 0, 0), (True, False, True)),
                                          ((0, 0, 0), (True, True, False)),
                                          ((0, 0, 1), (True, True, True))):
            with self.subTest(statuses=statuses), tempfile.TemporaryDirectory() as value:
                root = self.root(value)
                (root / "runtime").mkdir(mode=0o700)
                endpoint = root / "endpoint-managed-tests"
                worker = root / "carrier-worker"
                expected_init = [sys.executable, str(Path(harness.__file__).resolve()), "--namespace-child",
                                 str(root), str(endpoint), str(worker)]
                process = mock.Mock()
                process.stdin = mock.Mock()
                process.poll.return_value = None
                process.wait.return_value = 0
                with mock.patch.object(harness, "child_inputs"), \
                    mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                        os.fsencode(arg) for arg in expected_init) + b"\0"), \
                    mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                    mock.patch.object(harness.subprocess, "Popen", return_value=process), \
                    mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                    mock.patch.object(harness, "evidence", side_effect=evidence_values), \
                    mock.patch.object(harness.subprocess, "run", side_effect=[mock.Mock(returncode=status) for status in statuses]) as run:
                    self.assertEqual(harness.bus_child(root, endpoint, worker), 1)
                self.assertEqual(run.call_count, 2 if statuses[1] or not evidence_values[1] else 3)

    def test_bus_child_refuses_each_future_marker_created_by_an_earlier_stage(self) -> None:
        for producer, name, payload in (
                (0, harness.INTERRUPTIONS_MARKER_NAME, harness.INTERRUPTIONS_MARKER_PAYLOAD),
                (0, harness.READINESS_MARKER_NAME, harness.READINESS_MARKER_PAYLOAD),
                (0, harness.RUNTIME_MARKER_NAME, harness.RUNTIME_MARKER_PAYLOAD),
                (0, harness.FILE_IMPORT_MARKER_NAME, harness.FILE_IMPORT_MARKER_PAYLOAD),
                (0, *FILE_PACKAGE_RECORD),
                (0, *FILE_IO_RECORD),
                (0, harness.PENDING_MARKER_NAME, harness.PENDING_MARKER_PAYLOAD),
                (1, harness.PENDING_MARKER_NAME, harness.PENDING_MARKER_PAYLOAD),
                (1, harness.READINESS_MARKER_NAME, harness.READINESS_MARKER_PAYLOAD),
                (1, harness.RUNTIME_MARKER_NAME, harness.RUNTIME_MARKER_PAYLOAD),
                (1, harness.FILE_IMPORT_MARKER_NAME, harness.FILE_IMPORT_MARKER_PAYLOAD),
                (1, *FILE_PACKAGE_RECORD),
                (1, *FILE_IO_RECORD),
                (2, harness.READINESS_MARKER_NAME, harness.READINESS_MARKER_PAYLOAD),
                (2, harness.RUNTIME_MARKER_NAME, harness.RUNTIME_MARKER_PAYLOAD),
                (2, harness.FILE_IMPORT_MARKER_NAME, harness.FILE_IMPORT_MARKER_PAYLOAD),
                (2, *FILE_PACKAGE_RECORD),
                (2, *FILE_IO_RECORD),
                (3, harness.RUNTIME_MARKER_NAME, harness.RUNTIME_MARKER_PAYLOAD),
                (3, harness.FILE_IMPORT_MARKER_NAME, harness.FILE_IMPORT_MARKER_PAYLOAD),
                (3, *FILE_PACKAGE_RECORD),
                (3, *FILE_IO_RECORD),
                (4, harness.FILE_IMPORT_MARKER_NAME, harness.FILE_IMPORT_MARKER_PAYLOAD),
                (4, *FILE_PACKAGE_RECORD),
                (4, *FILE_IO_RECORD),
                (5, *FILE_PACKAGE_RECORD),
                (5, *FILE_IO_RECORD),
                (6, *FILE_IO_RECORD),
                *((index, *FILE_INTENT_RECORD) for index in range(8)),
                *((index, *FILE_CRASH_RECORD) for index in range(9)),
                *((index, *FILE_LOSS_RECORD) for index in range(10)),
                *((index, *FILE_REJECTION_RECORD) for index in range(11)),
                *((index, *FILE_READINESS_RECORD) for index in range(12))):
            with self.subTest(producer=producer, name=name), tempfile.TemporaryDirectory() as value:
                root = self.root(value)
                (root / "runtime").mkdir(mode=0o700)
                endpoint = root / "endpoint-managed-tests"
                worker = root / "carrier-worker"
                expected_init = [sys.executable, str(Path(harness.__file__).resolve()), "--namespace-child",
                                 str(root), str(endpoint), str(worker)]
                process = mock.Mock()
                process.stdin = mock.Mock()
                process.poll.return_value = None
                process.wait.return_value = 0
                invoked = []

                def earlier_stage(command, **_kwargs):
                    later_selector = {4: harness.RUNTIME_TEST_NAME,
                                      5: harness.FILE_IMPORT_TEST_NAME,
                                      6: FILE_PACKAGE_SELECTOR,
                                      7: FILE_IO_SELECTOR,
                                      8: FILE_INTENT_SELECTOR,
                                      9: FILE_CRASH_SELECTOR,
                                      10: FILE_LOSS_SELECTOR,
                                      11: FILE_REJECTION_SELECTOR}.get(producer)
                    if (producer >= 4 and command[2] == later_selector) or \
                            (producer < 4 and len(invoked) == producer):
                        marker = root / "tests" / name
                        marker.write_bytes(payload)
                        marker.chmod(0o600)
                    invoked.append(command)
                    return mock.Mock(returncode=0)

                with mock.patch.object(harness, "child_inputs"), \
                    mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                        os.fsencode(arg) for arg in expected_init) + b"\0"), \
                    mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                    mock.patch.object(harness.subprocess, "Popen", return_value=process), \
                    mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                    mock.patch.object(harness, "readiness_preflight"), \
                    mock.patch.object(harness, "_ManagedReadinessReplacement") as manager_type, \
                    mock.patch.object(harness, "evidence", return_value=True), \
                    mock.patch.object(harness.subprocess, "run", side_effect=earlier_stage) as run:
                    manager_type.return_value.wait.return_value = 0
                    if producer == 3:
                        def manufacture_future_marker(*_args, **_kwargs):
                            marker = root / "tests" / name
                            marker.write_bytes(payload)
                            marker.chmod(0o600)
                            return 0
                        manager_type.return_value.wait.side_effect = manufacture_future_marker
                    with self.assertRaises(ValueError):
                        harness.bus_child(root, endpoint, worker)
                self.assertEqual(run.call_count, producer if producer >= 3 else producer + 1)
                if producer >= 3:
                    manager_type.return_value.close.assert_called_once_with()
                else:
                    process.terminate.assert_called_once_with()

    def test_direct_namespace_child_invocation_refuses_outside_namespace(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            self.assertEqual(
                harness.main(["--namespace-child", str(root), str(root / "e"), str(root / "w")]),
                1,
            )

    def prepared_context(self, root: Path) -> dict[str, str]:
        for name in ("data", "config", "cache", "state", "runtime", "tests"):
            (root / name).mkdir(mode=0o700)
        marker = root / "private-marker"
        marker.write_bytes(harness.custody.MARKER_TEXT.encode("ascii"))
        marker.chmod(0o600)
        env = harness.private_env(root)
        env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        return env

    def test_pre_bus_context_accepts_private_tree_without_bus(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            env = self.prepared_context(root)
            with mock.patch.dict(os.environ, env, clear=True):
                self.assertTrue(harness.pre_bus_context(root))

    def test_pre_bus_context_rejects_bus_ambient_xdg_and_marker_changes(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            env = self.prepared_context(root)
            for mutate in (
                    lambda: os.environ.__setitem__("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/x"),
                    lambda: (root / "bus").write_bytes(b"existing"),
                    lambda: os.environ.__setitem__("XDG_STATE_HOME", str(root / "wrong")),
                    lambda: (root / "private-marker").write_bytes(b"wrong\n"),
            ):
                with mock.patch.dict(os.environ, env, clear=True):
                    with self.subTest(mutate=mutate):
                        marker = root / "private-marker"
                        marker.write_bytes(harness.custody.MARKER_TEXT.encode("ascii"))
                        if (root / "bus").exists():
                            (root / "bus").unlink()
                        self.assertTrue(harness.pre_bus_context(root))
                        mutate()
                        self.assertFalse(harness.pre_bus_context(root))

    def test_namespace_child_validates_pre_bus_then_uses_fixed_dbus_command(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            endpoint, worker = root / "endpoint", root / "worker"
            with mock.patch.object(harness.os, "getpid", return_value=1), \
                mock.patch.object(harness, "child_inputs") as child_inputs, \
                mock.patch.object(harness.shutil, "which", return_value="/usr/bin/dbus-run-session"), \
                mock.patch.object(harness.subprocess, "run", return_value=mock.Mock(returncode=7)) as run:
                self.assertEqual(harness.namespace_child(root, endpoint, worker), 7)
            child_inputs.assert_called_once_with(root, endpoint, worker, before_bus=True)
            command = run.call_args.args[0]
            self.assertEqual(command[:3], ["/usr/bin/dbus-run-session", f"--config-file={root / 'dbus.conf'}", "--"])
            self.assertEqual(run.call_args.kwargs["timeout"], harness.RUN_TIMEOUT)

    def test_bus_child_runs_all_thirteen_stages_and_requires_all_markers(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            (root / "runtime").mkdir(mode=0o700)
            endpoint = root / "endpoint-managed-tests"
            worker = root / "carrier-worker"
            expected_init = [sys.executable, str(Path(harness.__file__).resolve()), "--namespace-child",
                             str(root), str(endpoint), str(worker)]
            daemon = mock.Mock(name="daemon")
            daemon.stdin = mock.Mock()
            daemon.poll.return_value = None
            daemon.wait.return_value = 0
            child = mock.Mock(name="readiness-child")
            child.poll.return_value = None
            child.wait.return_value = 0
            with mock.patch.object(harness, "child_inputs"), \
                mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                    os.fsencode(arg) for arg in expected_init) + b"\0"), \
                mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, child]) as popen, \
                mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                mock.patch.object(harness, "evidence",
                                  side_effect=[True] * 13) as evidence, \
                mock.patch.object(harness, "readiness_preflight"), \
                mock.patch.object(harness, "_ManagedReadinessReplacement") as manager_type, \
                mock.patch.object(harness.subprocess, "run",
                                  side_effect=[mock.Mock(returncode=0) for _ in range(12)]) as run:
                manager_type.return_value.wait.return_value = 0
                manager_type.return_value._owned_identity.side_effect = lambda: self.assertEqual(popen.call_count, 1)
                self.assertEqual(harness.bus_child(root, endpoint, worker), 0)
            self.assertEqual(run.call_count, 12)
            self.assertEqual(run.call_args_list[0].args[0][2], harness.TEST_NAME)
            self.assertEqual(run.call_args_list[1].args[0][2], harness.INTERRUPTIONS_TEST_NAME)
            self.assertEqual(run.call_args_list[2].args[0][2], harness.PENDING_TEST_NAME)
            self.assertEqual(run.call_args_list[3].args[0][2], harness.RUNTIME_TEST_NAME)
            self.assertEqual(run.call_args_list[4].args[0][2], harness.FILE_IMPORT_TEST_NAME)
            self.assertEqual(run.call_args_list[5].args[0][2], FILE_PACKAGE_SELECTOR)
            self.assertEqual(run.call_args_list[5].kwargs["timeout"], 300)
            self.assertEqual(run.call_args_list[5].kwargs["env"][FILE_PACKAGE_CONTROL], "1")
            self.assertEqual(run.call_args_list[6].args[0][2], FILE_IO_SELECTOR)
            self.assertEqual(run.call_args_list[6].kwargs["timeout"], 300)
            self.assertEqual(run.call_args_list[6].kwargs["env"][FILE_IO_CONTROL], "1")
            self.assertEqual(run.call_args_list[7].args[0][2], FILE_INTENT_SELECTOR)
            self.assertEqual(run.call_args_list[7].kwargs["timeout"], 360)
            self.assertEqual(run.call_args_list[7].kwargs["env"][FILE_INTENT_CONTROL], "1")
            self.assertEqual(run.call_args_list[8].args[0][2], FILE_CRASH_SELECTOR)
            self.assertEqual(run.call_args_list[8].kwargs["timeout"], 360)
            self.assertEqual(run.call_args_list[8].kwargs["env"][FILE_CRASH_CONTROL], "1")
            self.assertEqual(run.call_args_list[9].args[0][2], FILE_LOSS_SELECTOR)
            self.assertEqual(run.call_args_list[9].kwargs["timeout"], 360)
            self.assertEqual(run.call_args_list[9].kwargs["env"][FILE_LOSS_CONTROL], "1")
            self.assertEqual(run.call_args_list[10].args[0][2], FILE_REJECTION_SELECTOR)
            self.assertEqual(run.call_args_list[10].kwargs["timeout"], 360)
            self.assertEqual(run.call_args_list[10].kwargs["env"][FILE_REJECTION_CONTROL], "1")
            self.assertEqual(run.call_args_list[11].args[0][2], FILE_READINESS_SELECTOR)
            self.assertEqual(run.call_args_list[11].kwargs["timeout"], 360)
            self.assertEqual(run.call_args_list[11].kwargs["env"][FILE_READINESS_CONTROL], "1")
            for call in run.call_args_list[:7]:
                self.assertNotIn(FILE_INTENT_CONTROL, call.kwargs["env"])
            for control in (FILE_PACKAGE_CONTROL, FILE_IO_CONTROL):
                self.assertNotIn(control, run.call_args_list[7].kwargs["env"])
            for call in run.call_args_list[:6]:
                self.assertNotIn(FILE_IO_CONTROL, call.kwargs["env"])
            self.assertNotIn(FILE_PACKAGE_CONTROL, run.call_args_list[6].kwargs["env"])
            for call in run.call_args_list[:5]:
                self.assertNotIn(FILE_PACKAGE_CONTROL, call.kwargs["env"])
            self.assertEqual(run.call_args_list[0].kwargs["env"]["WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST"], "1")
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST", run.call_args_list[0].kwargs["env"])
            self.assertEqual(run.call_args_list[1].kwargs["env"]["WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST"], "1")
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST", run.call_args_list[1].kwargs["env"])
            self.assertEqual(run.call_args_list[2].kwargs["env"]["WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST"], "1")
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST", run.call_args_list[2].kwargs["env"])
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST", run.call_args_list[2].kwargs["env"])
            self.assertEqual(run.call_args_list[2].kwargs["env"].get("WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST"), None)
            self.assertEqual(run.call_args_list[3].kwargs["env"]["WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST"], "1")
            self.assertEqual(run.call_args_list[4].kwargs["timeout"], harness.FILE_IMPORT_TIMEOUT)
            self.assertEqual(run.call_args_list[4].kwargs["env"]["WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST"], "1")
            for key in ("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST",
                        "WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST"):
                self.assertNotIn(key, run.call_args_list[4].kwargs["env"])
            self.assertEqual(evidence.call_args_list[0].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[1].kwargs,
                             {"interruptions": True, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[2].kwargs,
                             {"interruptions": False, "pending": True, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[3].kwargs,
                             {"interruptions": False, "pending": False, "readiness": True,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[4].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": True, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[5].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": True, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[6].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": True,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[7].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": True, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[8].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": True, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[9].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": True,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[10].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": True, "file_rejection": False,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[11].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": True,
                              "file_readiness": False})
            self.assertEqual(evidence.call_args_list[12].kwargs,
                             {"interruptions": False, "pending": False, "readiness": False,
                              "runtime_loss": False, "file_import": False, "file_package": False,
                              "file_io": False, "file_intent": False, "file_crash": False,
                              "file_loss": False, "file_rejection": False,
                              "file_readiness": True})
            self.assertEqual(evidence.call_count, 13)
            self.assertEqual(popen.call_count, 2)
            self.assertEqual(popen.call_args_list[1].args[0][2], harness.READINESS_TEST_NAME)
            self.assertEqual(popen.call_args_list[1].kwargs["env"]["WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST"], "1")
            self.assertNotIn(FILE_PACKAGE_CONTROL, popen.call_args_list[1].kwargs["env"])
            self.assertNotIn(FILE_IO_CONTROL, popen.call_args_list[1].kwargs["env"])
            self.assertNotIn(FILE_INTENT_CONTROL, popen.call_args_list[1].kwargs["env"])
            self.assertEqual(manager_type.return_value.wait.call_count, 1)
            self.assertIs(manager_type.return_value.wait.call_args.args[0], child)
            self.assertEqual(manager_type.return_value.wait.call_args.kwargs, {"timeout_seconds": 300})
            manager_type.return_value._owned_identity.assert_called_once_with()
            manager_type.assert_called_once_with(
                daemon, "/daemon", "/gdbus", root, root / "tests", root / "runtime",
                daemon_env=mock.ANY,
            )
            manager_env = manager_type.call_args.kwargs["daemon_env"]
            expected_env = harness.private_env(root)
            expected_env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={root / 'bus'}"
            self.assertEqual(manager_env, expected_env)
            daemon.kill.assert_not_called()
            child.kill.assert_called_once_with()
            child.wait.assert_called()

    def test_bus_child_stops_after_failed_roundtrip_without_interruption_stage(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            (root / "runtime").mkdir(mode=0o700)
            endpoint = root / "endpoint-managed-tests"
            worker = root / "carrier-worker"
            expected_init = [sys.executable, str(Path(harness.__file__).resolve()), "--namespace-child",
                             str(root), str(endpoint), str(worker)]
            process = mock.Mock()
            process.stdin = mock.Mock()
            process.poll.return_value = None
            process.wait.return_value = 0
            with mock.patch.object(harness, "child_inputs"), \
                mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                    os.fsencode(arg) for arg in expected_init) + b"\0"), \
                mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                mock.patch.object(harness.subprocess, "Popen", return_value=process), \
                mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                mock.patch.object(harness, "evidence", return_value=True), \
                mock.patch.object(harness.subprocess, "run", return_value=mock.Mock(returncode=1)) as run:
                self.assertEqual(harness.bus_child(root, endpoint, worker), 1)
            self.assertEqual(run.call_count, 1)

    def test_bus_child_readiness_failure_uses_owned_cleanup_and_no_extra_launch(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            (root / "runtime").mkdir(mode=0o700)
            endpoint = root / "endpoint-managed-tests"
            worker = root / "carrier-worker"
            expected_init = [sys.executable, str(Path(harness.__file__).resolve()), "--namespace-child",
                             str(root), str(endpoint), str(worker)]
            daemon = mock.Mock(name="original-daemon")
            daemon.stdin = mock.Mock()
            daemon.poll.return_value = None
            daemon.wait.return_value = 0
            child = mock.Mock(name="readiness-child")
            child.poll.return_value = None
            events = []
            child.kill.side_effect = lambda: events.append("child-kill")
            child.wait.side_effect = lambda **_kwargs: events.append("child-wait")
            manager_type = mock.Mock()
            manager_type.return_value.wait.return_value = 1
            manager_type.return_value.close.side_effect = lambda: events.append("manager-close")
            with mock.patch.object(harness, "child_inputs"), \
                mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                    os.fsencode(arg) for arg in expected_init) + b"\0"), \
                mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, child]) as popen, \
                mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                mock.patch.object(harness, "evidence", return_value=True), \
                mock.patch.object(harness, "readiness_preflight"), \
                mock.patch.object(harness, "_ManagedReadinessReplacement", manager_type), \
                mock.patch.object(harness.subprocess, "run", side_effect=[
                    mock.Mock(returncode=0), mock.Mock(returncode=0), mock.Mock(returncode=0)
                ]) as run:
                self.assertEqual(harness.bus_child(root, endpoint, worker), 1)
            self.assertEqual(run.call_count, 3)
            self.assertEqual(popen.call_count, 2)
            manager_type.return_value.close.assert_called_once_with()
            self.assertEqual(events, ["child-kill", "child-wait", "manager-close"])
            daemon.kill.assert_not_called()

    def test_bus_child_readiness_timeout_still_closes_latest_manager(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            (root / "runtime").mkdir(mode=0o700)
            endpoint = root / "endpoint-managed-tests"
            worker = root / "carrier-worker"
            expected_init = [sys.executable, str(Path(harness.__file__).resolve()), "--namespace-child",
                             str(root), str(endpoint), str(worker)]
            daemon = mock.Mock(name="original-daemon")
            daemon.stdin = mock.Mock()
            daemon.poll.return_value = None
            daemon.wait.return_value = 0
            child = mock.Mock(name="readiness-child")
            child.poll.return_value = None
            events = []
            child.kill.side_effect = lambda: events.append("child-kill")
            def child_wait(**_kwargs):
                events.append("child-wait")
                raise harness.subprocess.TimeoutExpired("fixed", 1)
            child.wait.side_effect = child_wait
            manager_type = mock.Mock()
            manager_type.return_value.wait.side_effect = harness.subprocess.TimeoutExpired("fixed", 1)
            manager_type.return_value.close.side_effect = lambda: events.append("manager-close")
            with mock.patch.object(harness, "child_inputs"), \
                mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                    os.fsencode(arg) for arg in expected_init) + b"\0"), \
                mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, child]) as popen, \
                mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                mock.patch.object(harness, "evidence", return_value=True), \
                mock.patch.object(harness, "readiness_preflight"), \
                mock.patch.object(harness, "_ManagedReadinessReplacement", manager_type), \
                mock.patch.object(harness.subprocess, "run", side_effect=[
                    mock.Mock(returncode=0), mock.Mock(returncode=0), mock.Mock(returncode=0)
                ]) as run:
                with self.assertRaises(harness.subprocess.TimeoutExpired):
                    harness.bus_child(root, endpoint, worker)
            self.assertEqual(run.call_count, 3)
            self.assertEqual(popen.call_count, 2)
            manager_type.return_value.close.assert_called_once_with()
            self.assertEqual(events, ["child-kill", "child-wait", "manager-close"])
            daemon.kill.assert_not_called()

    def test_bus_child_readiness_missing_fourth_evidence_refuses_after_wait(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            (root / "runtime").mkdir(mode=0o700)
            endpoint = root / "endpoint-managed-tests"
            worker = root / "carrier-worker"
            expected_init = [sys.executable, str(Path(harness.__file__).resolve()), "--namespace-child",
                             str(root), str(endpoint), str(worker)]
            daemon = mock.Mock()
            daemon.stdin = mock.Mock()
            daemon.poll.return_value = None
            daemon.wait.return_value = 0
            child = mock.Mock()
            child.poll.return_value = None
            manager_type = mock.Mock()
            manager_type.return_value.wait.return_value = 0
            with mock.patch.object(harness, "child_inputs"), \
                mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                    os.fsencode(arg) for arg in expected_init) + b"\0"), \
                mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, child]), \
                mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                mock.patch.object(harness, "readiness_preflight"), \
                mock.patch.object(harness, "_ManagedReadinessReplacement", manager_type), \
                mock.patch.object(harness, "evidence", side_effect=[True, True, True, False]), \
                mock.patch.object(harness.subprocess, "run", side_effect=[
                    mock.Mock(returncode=0), mock.Mock(returncode=0), mock.Mock(returncode=0)
                ]) as run:
                self.assertEqual(harness.bus_child(root, endpoint, worker), 1)
            self.assertEqual(run.call_count, 3)
            manager_type.return_value.close.assert_called_once_with()
            child.kill.assert_called_once_with()
            child.wait.assert_called()

    def test_bus_child_readiness_identity_failure_closes_manager_before_child_launch(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            (root / "runtime").mkdir(mode=0o700)
            endpoint = root / "endpoint-managed-tests"
            worker = root / "carrier-worker"
            expected_init = [sys.executable, str(Path(harness.__file__).resolve()), "--namespace-child",
                             str(root), str(endpoint), str(worker)]
            daemon = mock.Mock()
            daemon.stdin = mock.Mock()
            daemon.poll.return_value = None
            manager = mock.Mock(name="manager")
            manager._owned_identity = mock.Mock(side_effect=ValueError("private"))
            manager.close.side_effect = lambda: None
            with mock.patch.object(harness, "child_inputs"), \
                mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                    os.fsencode(arg) for arg in expected_init) + b"\0"), \
                mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                mock.patch.object(harness.subprocess, "Popen", return_value=daemon) as popen, \
                mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                mock.patch.object(harness, "readiness_preflight"), \
                mock.patch.object(harness, "_ManagedReadinessReplacement", return_value=manager), \
                mock.patch.object(harness, "evidence", return_value=True), \
                mock.patch.object(harness.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
                with self.assertRaises(ValueError):
                    harness.bus_child(root, endpoint, worker)
            manager._owned_identity.assert_called_once_with()
            self.assertEqual(popen.call_count, 1)
            self.assertEqual(run.call_count, 3)
            manager.close.assert_called_once_with()

    def test_readiness_wait_refusal_closes_actual_managers_latest_owned_child(self) -> None:
        for reap_fails in (False, True):
            with self.subTest(reap_fails=reap_fails), tempfile.TemporaryDirectory() as value:
                root = self.root(value)
                (root / "runtime").mkdir(mode=0o700)
                endpoint, worker = root / "endpoint", root / "worker"
                expected_init = [sys.executable, str(Path(harness.__file__).resolve()),
                                 "--namespace-child", str(root), str(endpoint), str(worker)]
                daemon, child, latest = (mock.Mock(name=name) for name in
                                         ("original-daemon", "test-child", "latest-daemon"))
                daemon.stdin = mock.Mock()
                child.poll.return_value = latest.poll.return_value = None
                events = []
                child.kill.side_effect = lambda: events.append("test-kill")

                def reap_test(*, timeout):
                    self.assertEqual(timeout, 5)
                    events.append("test-wait")
                    if reap_fails:
                        raise harness.subprocess.TimeoutExpired("fixed", 5)
                    return 0

                child.wait.side_effect = reap_test
                latest.terminate.side_effect = lambda: events.append("latest-term")
                latest.wait.side_effect = lambda **_kwargs: events.append("latest-wait")

                def refuse_after_replacement(manager, test, *, timeout_seconds):
                    self.assertIs(manager.process, daemon)
                    self.assertIs(test, child)
                    self.assertEqual(timeout_seconds, 300)
                    manager.process = latest
                    raise ValueError("private service ownership mismatch")

                with mock.patch.object(harness, "child_inputs"), \
                    mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                        os.fsencode(arg) for arg in expected_init) + b"\0"), \
                    mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                    mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, child]), \
                    mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                    mock.patch.object(harness, "readiness_preflight"), \
                    mock.patch.object(harness, "evidence", return_value=True), \
                    mock.patch.object(harness._ManagedReadinessReplacement, "_owned_identity"), \
                    mock.patch.object(harness._ManagedReadinessReplacement, "wait", refuse_after_replacement), \
                    mock.patch.object(harness.subprocess, "run", return_value=mock.Mock(returncode=0)):
                    expected = harness.subprocess.TimeoutExpired if reap_fails else ValueError
                    with self.assertRaises(expected):
                        harness.bus_child(root, endpoint, worker)
                self.assertEqual(events, ["test-kill", "test-wait", "latest-term", "latest-wait"])
                daemon.terminate.assert_not_called()
                daemon.kill.assert_not_called()
                daemon.wait.assert_not_called()
                latest.wait.assert_called_once_with(timeout=5)

    def test_runtime_loss_marker_is_independent_exact_and_refuses_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            marker = root / "tests" / harness.RUNTIME_MARKER_NAME
            self.assertFalse(harness.evidence(root, runtime_loss=True))
            marker.write_bytes(harness.RUNTIME_MARKER_PAYLOAD)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, runtime_loss=True))
            self.assertFalse(harness.evidence(root))
            for payload in (b"", b"native-managed-runtime-loss-v1:7\n",
                            harness.RUNTIME_MARKER_PAYLOAD + b"stale"):
                marker.write_bytes(payload)
                self.assertFalse(harness.evidence(root, runtime_loss=True))
            marker.write_bytes(harness.RUNTIME_MARKER_PAYLOAD)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, runtime_loss=True))
            marker.chmod(0o600)
            alias = root / "alias"
            alias.hardlink_to(marker)
            self.assertFalse(harness.evidence(root, runtime_loss=True))
            alias.unlink()
            marker.unlink()
            marker.symlink_to(root / "missing")
            self.assertFalse(harness.evidence(root, runtime_loss=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, runtime_loss=True))

    def test_file_import_marker_is_independent_exact_and_refuses_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            marker = root / "tests" / harness.FILE_IMPORT_MARKER_NAME
            self.assertFalse(harness.evidence(root, file_import=True))
            marker.write_bytes(harness.FILE_IMPORT_MARKER_PAYLOAD)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, file_import=True))
            for kwargs in ({}, {"runtime_loss": True}, {"readiness": True}):
                with self.subTest(kwargs=kwargs):
                    self.assertFalse(harness.evidence(root, **kwargs))
            for payload in (b"", b"native-file-import-v1:4:8:3\n",
                            harness.FILE_IMPORT_MARKER_PAYLOAD + b"stale"):
                marker.write_bytes(payload)
                self.assertFalse(harness.evidence(root, file_import=True))
            marker.write_bytes(harness.FILE_IMPORT_MARKER_PAYLOAD)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, file_import=True))
            marker.chmod(0o600)
            alias = root / "file-import-alias"
            alias.hardlink_to(marker)
            self.assertFalse(harness.evidence(root, file_import=True))
            alias.unlink()
            marker.unlink()
            marker.symlink_to(root / "missing")
            self.assertFalse(harness.evidence(root, file_import=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, file_import=True))

    def test_runtime_loss_mode_refuses_every_conflict_and_non_boolean(self) -> None:
        for mode in ("interruptions", "pending", "readiness", "file_import", "file_package",
                     "file_io", "file_intent", "file_crash", "file_loss", "file_rejection",
                     "file_readiness"):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                harness.stage_contract(runtime_loss=True, **{mode: True})
        for value in (1, 0, None, "true", [], {}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                harness.stage_contract(runtime_loss=value)

    def test_file_import_mode_refuses_every_conflict_and_non_boolean(self) -> None:
        for mode in ("interruptions", "pending", "readiness", "runtime_loss", "file_package",
                     "file_io", "file_intent", "file_crash", "file_loss", "file_rejection",
                     "file_readiness"):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                harness.stage_contract(file_import=True, **{mode: True})
        for value in (1, 0, None, "true", [], {}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                harness.stage_contract(file_import=value)

    def test_file_package_mode_refuses_every_conflict_and_non_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            for mode in ("interruptions", "pending", "readiness", "runtime_loss", "file_import",
                         "file_io", "file_intent", "file_crash", "file_loss", "file_rejection",
                         "file_readiness"):
                kwargs = {"file_package": True, mode: True}
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(**kwargs)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", **kwargs)
                    self.assertFalse(harness.evidence(root, **kwargs))
            for value in (1, 0, None, "true", [], {}):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(file_package=value)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", file_package=value)
                    self.assertFalse(harness.evidence(root, file_package=value))

    def test_file_io_mode_refuses_every_conflict_and_non_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            for mode in ("interruptions", "pending", "readiness", "runtime_loss",
                         "file_import", "file_package", "file_intent", "file_crash", "file_loss",
                         "file_rejection", "file_readiness"):
                kwargs = {"file_io": True, mode: True}
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(**kwargs)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", **kwargs)
                    self.assertFalse(harness.evidence(root, **kwargs))
            for value in (1, 0, None, "true", [], {}):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(file_io=value)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", file_io=value)
                    self.assertFalse(harness.evidence(root, file_io=value))

    def test_package_control_is_scrubbed_then_enabled_only_for_its_stage(self) -> None:
        stages = (
            ({}, "WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST"),
            ({"interruptions": True}, "WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST"),
            ({"pending": True}, "WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST"),
            ({"readiness": True}, "WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST"),
            ({"runtime_loss": True}, "WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST"),
            ({"file_import": True}, "WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST"),
            ({"file_package": True}, FILE_PACKAGE_CONTROL),
            ({"file_io": True}, FILE_IO_CONTROL),
            ({"file_intent": True}, FILE_INTENT_CONTROL),
            ({"file_crash": True}, FILE_CRASH_CONTROL),
            ({"file_loss": True}, FILE_LOSS_CONTROL),
            ({"file_rejection": True}, FILE_REJECTION_CONTROL),
            ({"file_readiness": True}, FILE_READINESS_CONTROL),
        )
        controls = {control for _, control in stages}
        poison = dict.fromkeys(controls, "ambient")
        poison[FILE_PACKAGE_CONTROL + "_UNEXPECTED"] = "ambient"
        poison[FILE_IO_CONTROL + "_UNEXPECTED"] = "ambient"
        poison[FILE_INTENT_CONTROL + "_UNEXPECTED"] = "ambient"
        poison["WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_WORKER"] = "ambient"
        poison["WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_INDEX"] = "ambient"
        with tempfile.TemporaryDirectory() as value, mock.patch.dict(os.environ, poison):
            root = self.root(value)
            private = harness.private_env(root)
            for control in poison:
                self.assertNotIn(control, private)
            for kwargs, selected in stages:
                with self.subTest(kwargs=kwargs):
                    env = harness.test_environment(root, root / "worker", **kwargs)
                    self.assertEqual({key: env[key] for key in controls if key in env},
                                     {selected: "1"})
                    self.assertNotIn(FILE_PACKAGE_CONTROL + "_UNEXPECTED", env)
                    self.assertNotIn(FILE_IO_CONTROL + "_UNEXPECTED", env)
                    self.assertNotIn(FILE_INTENT_CONTROL + "_UNEXPECTED", env)
                    self.assertNotIn("WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_WORKER", env)
                    self.assertNotIn("WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_INDEX", env)
                    self.assertEqual(env["WOBBEGONG_RUN_NATIVE_RECOVERY_TEST"], "1")

    def test_file_package_marker_exact_bytes_and_filesystem_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            name, payload = FILE_PACKAGE_RECORD
            marker = root / "tests" / name
            self.assertFalse(harness.evidence(root, file_package=True))
            marker.write_bytes(payload)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, file_package=True))
            for kwargs in ({}, {"interruptions": True}, {"pending": True},
                           {"readiness": True}, {"runtime_loss": True}, {"file_import": True},
                           {"file_io": True}):
                with self.subTest(other_stage=kwargs):
                    self.assertFalse(harness.evidence(root, **kwargs))
            invalid = (
                b"", b"native-file-package-v1:3:8:6\n", b"native-file-package-v1:4:7:6\n",
                b"native-file-package-v1:4:8:5\n", b"native-file-package-v1:04:8:6\n",
                b"native-file-package-v2:4:8:6\n", b"native-file-package-v1:4:8:6",
                b"native-file-package-v1:4:8:6\r\n", payload + b"stale", payload * 2,
                b"\xff" * len(payload), b"x" * 65,
            )
            for index, content in enumerate(invalid):
                with self.subTest(invalid_index=index):
                    marker.write_bytes(content)
                    self.assertFalse(harness.evidence(root, file_package=True))
            marker.write_bytes(payload)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, file_package=True))
            marker.chmod(0o600)
            with mock.patch.object(harness.custody.os, "getuid", return_value=os.getuid() + 1):
                self.assertFalse(harness.evidence(root, file_package=True))
            alias = root / "package-alias"
            alias.hardlink_to(marker)
            self.assertFalse(harness.evidence(root, file_package=True))
            alias.unlink()
            marker.unlink()
            target = root / "package-target"
            target.write_bytes(payload)
            target.chmod(0o600)
            marker.symlink_to(target)
            self.assertFalse(harness.evidence(root, file_package=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, file_package=True))
            marker.unlink()
            marker.mkdir(mode=0o700)
            self.assertFalse(harness.evidence(root, file_package=True))
            for failure in (OSError(errno.EIO, "fixed fixture failure"), ValueError("fixed")):
                with mock.patch.object(harness.custody, "_read_restart_request", side_effect=failure):
                    self.assertFalse(harness.evidence(root, file_package=True))

    def test_runtime_stage_retains_latest_daemon_through_success_failure_and_timeout(self) -> None:
        for mode in ("success", "failure", "missing-marker", "timeout"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as value:
                root = self.root(value)
                (root / "runtime").mkdir(mode=0o700)
                endpoint, worker = root / "endpoint", root / "worker"
                expected_init = [sys.executable, str(Path(harness.__file__).resolve()),
                                 "--namespace-child", str(root), str(endpoint), str(worker)]
                daemon, child, latest = (mock.Mock(name=name) for name in
                                         ("original", "ready-test", "latest"))
                daemon.stdin = mock.Mock()
                child.poll.return_value = 0
                latest.poll.return_value = None
                latest.wait.return_value = 0
                launched = []

                def replaced(manager, test, *, timeout_seconds):
                    self.assertIs(manager.process, daemon)
                    self.assertIs(test, child)
                    self.assertEqual(timeout_seconds, 300)
                    manager.process = latest
                    launched.append(harness.READINESS_TEST_NAME)
                    return 0

                def stage(command, **kwargs):
                    selector = command[2]
                    launched.append(selector)
                    if selector == harness.RUNTIME_TEST_NAME:
                        self.assertEqual(kwargs["timeout"], 180)
                        self.assertEqual(kwargs["env"], harness.test_environment(root, worker, runtime_loss=True))
                        latest.terminate.assert_not_called()
                        latest.wait.assert_not_called()
                        if mode == "timeout":
                            raise harness.subprocess.TimeoutExpired("fixed", 180)
                        return mock.Mock(returncode=int(mode == "failure"))
                    return mock.Mock(returncode=0)

                with mock.patch.object(harness, "child_inputs"), \
                    mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                        os.fsencode(arg) for arg in expected_init) + b"\0"), \
                    mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                    mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, child]), \
                    mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                    mock.patch.object(harness, "readiness_preflight"), \
                    mock.patch.object(harness._ManagedReadinessReplacement, "_owned_identity"), \
                    mock.patch.object(harness._ManagedReadinessReplacement, "wait", replaced), \
                    mock.patch.object(harness, "evidence", side_effect=[True] * 4
                                      + [mode != "missing-marker"]
                                      + ([True] * 8 if mode == "success" else [])) as evidence, \
                    mock.patch.object(harness.subprocess, "run", side_effect=stage):
                    if mode == "timeout":
                        with self.assertRaises(harness.subprocess.TimeoutExpired):
                            harness.bus_child(root, endpoint, worker)
                    else:
                        self.assertEqual(harness.bus_child(root, endpoint, worker), int(mode != "success"))
                expected = [harness.TEST_NAME, harness.INTERRUPTIONS_TEST_NAME,
                            harness.PENDING_TEST_NAME, harness.READINESS_TEST_NAME,
                            harness.RUNTIME_TEST_NAME]
                if mode == "success":
                    expected.extend((harness.FILE_IMPORT_TEST_NAME, FILE_PACKAGE_SELECTOR,
                                     FILE_IO_SELECTOR, FILE_INTENT_SELECTOR, FILE_CRASH_SELECTOR,
                                     FILE_LOSS_SELECTOR, FILE_REJECTION_SELECTOR,
                                     FILE_READINESS_SELECTOR))
                self.assertEqual(launched, expected)
                self.assertEqual(evidence.call_count, 4 if mode in ("failure", "timeout")
                                 else 5 if mode == "missing-marker" else 13)
                latest.terminate.assert_called_once_with()
                latest.wait.assert_called_once_with(timeout=5)
                daemon.terminate.assert_not_called()
                daemon.kill.assert_not_called()
                daemon.wait.assert_not_called()
                child.kill.assert_not_called()

    def test_file_io_marker_exact_bytes_and_filesystem_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            name, payload = FILE_IO_RECORD
            marker = root / "tests" / name
            self.assertFalse(harness.evidence(root, file_io=True))
            marker.write_bytes(payload)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, file_io=True))
            for kwargs in ({}, {"interruptions": True}, {"pending": True},
                           {"readiness": True}, {"runtime_loss": True},
                           {"file_import": True}, {"file_package": True}):
                with self.subTest(other_stage=kwargs):
                    self.assertFalse(harness.evidence(root, **kwargs))
            invalid = (
                b"", b"native-file-package-io-v1:3:8:6\n", b"native-file-package-io-v1:4:7:6\n",
                b"native-file-package-io-v1:4:8:5\n", b"native-file-package-io-v1:04:8:6\n",
                b"native-file-package-io-v2:4:8:6\n", b"native-file-package-io-v1:4:8:6",
                b"native-file-package-io-v1:4:8:6\r\n", FILE_PACKAGE_RECORD[1],
                payload + b"stale", payload * 2, b"\xff" * len(payload), b"x" * 65,
            )
            for index, content in enumerate(invalid):
                with self.subTest(invalid_index=index):
                    marker.write_bytes(content)
                    self.assertFalse(harness.evidence(root, file_io=True))
            marker.write_bytes(payload)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, file_io=True))
            marker.chmod(0o600)
            with mock.patch.object(harness.custody.os, "getuid", return_value=os.getuid() + 1):
                self.assertFalse(harness.evidence(root, file_io=True))
            alias = root / "file-io-alias"
            alias.hardlink_to(marker)
            self.assertFalse(harness.evidence(root, file_io=True))
            alias.unlink()
            marker.unlink()
            target = root / "file-io-target"
            target.write_bytes(payload)
            target.chmod(0o600)
            marker.symlink_to(target)
            self.assertFalse(harness.evidence(root, file_io=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, file_io=True))
            marker.unlink()
            marker.mkdir(mode=0o700)
            self.assertFalse(harness.evidence(root, file_io=True))
            for failure in (OSError(errno.EIO, "fixed fixture failure"), ValueError("fixed")):
                with mock.patch.object(harness.custody, "_read_restart_request", side_effect=failure):
                    self.assertFalse(harness.evidence(root, file_io=True))

    def test_file_intent_mode_refuses_every_conflict_and_non_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            for mode in ("interruptions", "pending", "readiness", "runtime_loss",
                         "file_import", "file_package", "file_io", "file_crash", "file_loss",
                         "file_rejection", "file_readiness"):
                kwargs = {"file_intent": True, mode: True}
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(**kwargs)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", **kwargs)
                    self.assertFalse(harness.evidence(root, **kwargs))
            for value in (1, 0, None, "true", [], {}):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(file_intent=value)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", file_intent=value)
                    self.assertFalse(harness.evidence(root, file_intent=value))

    def test_file_intent_marker_exact_bytes_and_filesystem_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            name, payload = FILE_INTENT_RECORD
            marker = root / "tests" / name
            self.assertFalse(harness.evidence(root, file_intent=True))
            marker.write_bytes(payload)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, file_intent=True))
            for kwargs in ({}, {"interruptions": True}, {"pending": True},
                           {"readiness": True}, {"runtime_loss": True},
                           {"file_import": True}, {"file_package": True}, {"file_io": True}):
                with self.subTest(other_stage=kwargs):
                    self.assertFalse(harness.evidence(root, **kwargs))
            invalid = (
                b"", b"native-file-export-intent-v1:3:8:8\n", b"native-file-export-intent-v1:4:7:8\n",
                b"native-file-export-intent-v1:4:8:7\n", b"native-file-export-intent-v1:04:8:8\n",
                b"native-file-export-intent-v2:4:8:8\n", b"native-file-export-intent-v1:4:8:8",
                b"native-file-export-intent-v1:4:8:8\r\n", FILE_PACKAGE_RECORD[1], FILE_IO_RECORD[1],
                payload + b"stale", payload * 2, b"\xff" * len(payload), b"x" * 65,
            )
            for index, content in enumerate(invalid):
                with self.subTest(invalid_index=index):
                    marker.write_bytes(content)
                    self.assertFalse(harness.evidence(root, file_intent=True))
            marker.write_bytes(payload)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, file_intent=True))
            marker.chmod(0o600)
            with mock.patch.object(harness.custody.os, "getuid", return_value=os.getuid() + 1):
                self.assertFalse(harness.evidence(root, file_intent=True))
            alias = root / "file-intent-alias"
            alias.hardlink_to(marker)
            self.assertFalse(harness.evidence(root, file_intent=True))
            alias.unlink()
            marker.unlink()
            target = root / "file-intent-target"
            target.write_bytes(payload)
            target.chmod(0o600)
            marker.symlink_to(target)
            self.assertFalse(harness.evidence(root, file_intent=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, file_intent=True))
            marker.unlink()
            marker.mkdir(mode=0o700)
            self.assertFalse(harness.evidence(root, file_intent=True))
            for failure in (OSError(errno.EIO, "fixed fixture failure"), ValueError("fixed")):
                with mock.patch.object(harness.custody, "_read_restart_request", side_effect=failure):
                    self.assertFalse(harness.evidence(root, file_intent=True))

    def test_file_crash_mode_refuses_every_conflict_and_non_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            for mode in ("interruptions", "pending", "readiness", "runtime_loss", "file_import",
                         "file_package", "file_io", "file_intent", "file_loss",
                         "file_rejection", "file_readiness"):
                kwargs = {"file_crash": True, mode: True}
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(**kwargs)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", **kwargs)
                    self.assertFalse(harness.evidence(root, **kwargs))
            for invalid in (1, 0, None, "true", [], {}):
                with self.subTest(invalid=invalid):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(file_crash=invalid)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", file_crash=invalid)
                    self.assertFalse(harness.evidence(root, file_crash=invalid))

    def test_file_crash_marker_is_independent_exact_and_refuses_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            name, payload = FILE_CRASH_RECORD
            marker = root / "tests" / name
            self.assertFalse(harness.evidence(root, file_crash=True))
            marker.write_bytes(payload)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, file_crash=True))
            for kwargs in ({}, {"file_intent": True}, {"file_io": True}, {"file_package": True}):
                with self.subTest(other_stage=kwargs):
                    self.assertFalse(harness.evidence(root, **kwargs))
            for content in (b"", payload[:-1], payload + b"stale", payload * 2,
                            b"native-prepared-file-crashes-v1:8:8:7\n", FILE_INTENT_RECORD[1]):
                marker.write_bytes(content)
                self.assertFalse(harness.evidence(root, file_crash=True))
            marker.write_bytes(payload)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, file_crash=True))
            marker.chmod(0o600)
            alias = root / "file-crash-alias"
            alias.hardlink_to(marker)
            self.assertFalse(harness.evidence(root, file_crash=True))
            alias.unlink()
            marker.unlink()
            target = root / "file-crash-target"
            target.write_bytes(payload)
            target.chmod(0o600)
            marker.symlink_to(target)
            self.assertFalse(harness.evidence(root, file_crash=True))

    def test_file_loss_mode_refuses_every_conflict_and_non_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            for mode in ("interruptions", "pending", "readiness", "runtime_loss", "file_import",
                         "file_package", "file_io", "file_intent", "file_crash",
                         "file_rejection", "file_readiness"):
                kwargs = {"file_loss": True, mode: True}
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(**kwargs)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", **kwargs)
                    self.assertFalse(harness.evidence(root, **kwargs))
            for invalid in (1, 0, None, "true", [], {}):
                with self.subTest(invalid=invalid):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(file_loss=invalid)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", file_loss=invalid)
                    self.assertFalse(harness.evidence(root, file_loss=invalid))

    def test_file_loss_marker_is_independent_exact_and_refuses_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            name, payload = FILE_LOSS_RECORD
            marker = root / "tests" / name
            self.assertFalse(harness.evidence(root, file_loss=True))
            marker.write_bytes(payload)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, file_loss=True))
            for kwargs in ({}, {"file_crash": True}, {"file_intent": True}, {"file_io": True}):
                with self.subTest(other_stage=kwargs):
                    self.assertFalse(harness.evidence(root, **kwargs))
            for content in (b"", payload[:-1], payload + b"stale", payload * 2,
                            b"native-prepared-file-loss-v1:40:31\n", FILE_CRASH_RECORD[1]):
                marker.write_bytes(content)
                self.assertFalse(harness.evidence(root, file_loss=True))
            marker.write_bytes(payload)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, file_loss=True))
            marker.chmod(0o600)
            alias = root / "file-loss-alias"
            alias.hardlink_to(marker)
            self.assertFalse(harness.evidence(root, file_loss=True))
            alias.unlink()
            marker.unlink()
            target = root / "file-loss-target"
            target.write_bytes(payload)
            target.chmod(0o600)
            marker.symlink_to(target)
            self.assertFalse(harness.evidence(root, file_loss=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, file_loss=True))

    def test_file_rejection_mode_refuses_every_conflict_and_non_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            for mode in ("interruptions", "pending", "readiness", "runtime_loss", "file_import",
                         "file_package", "file_io", "file_intent", "file_crash", "file_loss",
                         "file_readiness"):
                kwargs = {"file_rejection": True, mode: True}
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(**kwargs)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", **kwargs)
                    self.assertFalse(harness.evidence(root, **kwargs))
            for invalid in (1, 0, None, "true", [], {}):
                with self.subTest(invalid=invalid):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(file_rejection=invalid)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", file_rejection=invalid)
                    self.assertFalse(harness.evidence(root, file_rejection=invalid))

    def test_file_rejection_marker_is_independent_exact_and_refuses_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            name, payload = FILE_REJECTION_RECORD
            marker = root / "tests" / name
            self.assertFalse(harness.evidence(root, file_rejection=True))
            marker.write_bytes(payload)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, file_rejection=True))
            for kwargs in ({}, {"file_loss": True}, {"file_io": True}, {"file_package": True}):
                with self.subTest(other_stage=kwargs):
                    self.assertFalse(harness.evidence(root, **kwargs))
            for content in (b"", payload[:-1], payload + b"stale", payload * 2,
                            b"native-file-package-rejection-v1:48:52:3\n", FILE_IO_RECORD[1]):
                marker.write_bytes(content)
                self.assertFalse(harness.evidence(root, file_rejection=True))
            marker.write_bytes(payload)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, file_rejection=True))
            marker.chmod(0o600)
            alias = root / "file-rejection-alias"
            alias.hardlink_to(marker)
            self.assertFalse(harness.evidence(root, file_rejection=True))
            alias.unlink()
            marker.unlink()
            target = root / "file-rejection-target"
            target.write_bytes(payload)
            target.chmod(0o600)
            marker.symlink_to(target)
            self.assertFalse(harness.evidence(root, file_rejection=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, file_rejection=True))

    def test_file_readiness_mode_refuses_every_conflict_and_non_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            for mode in ("interruptions", "pending", "readiness", "runtime_loss", "file_import",
                         "file_package", "file_io", "file_intent", "file_crash", "file_loss",
                         "file_rejection"):
                kwargs = {"file_readiness": True, mode: True}
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(**kwargs)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", **kwargs)
                    self.assertFalse(harness.evidence(root, **kwargs))
            for invalid in (1, 0, None, "true", [], {}):
                with self.subTest(invalid=invalid):
                    with self.assertRaises(ValueError):
                        harness.stage_contract(file_readiness=invalid)
                    with self.assertRaises(ValueError):
                        harness.test_environment(root, root / "worker", file_readiness=invalid)
                    self.assertFalse(harness.evidence(root, file_readiness=invalid))

    def test_file_readiness_marker_is_independent_exact_and_refuses_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = self.root(value)
            name, payload = FILE_READINESS_RECORD
            marker = root / "tests" / name
            self.assertFalse(harness.evidence(root, file_readiness=True))
            marker.write_bytes(payload)
            marker.chmod(0o600)
            self.assertTrue(harness.evidence(root, file_readiness=True))
            for kwargs in ({}, {"file_rejection": True}, {"file_io": True}, {"readiness": True}):
                with self.subTest(other_stage=kwargs):
                    self.assertFalse(harness.evidence(root, **kwargs))
            for content in (b"", payload[:-1], payload + b"stale", payload * 2,
                            b"native-file-readiness-deadline-v1:20:8:4:31\n",
                            FILE_REJECTION_RECORD[1]):
                marker.write_bytes(content)
                self.assertFalse(harness.evidence(root, file_readiness=True))
            marker.write_bytes(payload)
            marker.chmod(0o644)
            self.assertFalse(harness.evidence(root, file_readiness=True))
            marker.chmod(0o600)
            alias = root / "file-readiness-alias"
            alias.hardlink_to(marker)
            self.assertFalse(harness.evidence(root, file_readiness=True))
            alias.unlink()
            marker.unlink()
            target = root / "file-readiness-target"
            target.write_bytes(payload)
            target.chmod(0o600)
            marker.symlink_to(target)
            self.assertFalse(harness.evidence(root, file_readiness=True))
            marker.unlink()
            os.mkfifo(marker, 0o600)
            self.assertFalse(harness.evidence(root, file_readiness=True))

    def test_file_import_stage_exact_environment_and_closed_failure_paths(self) -> None:
        for mode in ("success", "failure", "missing-marker", "timeout"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as value:
                root = self.root(value)
                (root / "runtime").mkdir(mode=0o700)
                endpoint, worker = root / "endpoint", root / "worker"
                expected_init = [sys.executable, str(Path(harness.__file__).resolve()),
                                 "--namespace-child", str(root), str(endpoint), str(worker)]
                daemon, child, latest = (mock.Mock(name=name) for name in
                                         ("original", "ready-test", "latest"))
                daemon.stdin = mock.Mock()
                child.poll.return_value = 0
                latest.poll.return_value = None
                latest.wait.return_value = 0
                launched = []

                def replaced(manager, test, *, timeout_seconds):
                    self.assertIs(manager.process, daemon)
                    self.assertIs(test, child)
                    self.assertEqual(timeout_seconds, harness.READINESS_TIMEOUT)
                    manager.process = latest
                    launched.append(harness.READINESS_TEST_NAME)
                    return 0

                def stage(command, **kwargs):
                    selector = command[2]
                    launched.append(selector)
                    if selector == harness.FILE_IMPORT_TEST_NAME:
                        self.assertEqual(kwargs["timeout"], harness.FILE_IMPORT_TIMEOUT)
                        self.assertEqual(
                            kwargs["env"],
                            harness.test_environment(root, worker, file_import=True),
                        )
                        if mode == "timeout":
                            raise harness.subprocess.TimeoutExpired(
                                "fixed", harness.FILE_IMPORT_TIMEOUT)
                        return mock.Mock(returncode=int(mode == "failure"))
                    return mock.Mock(returncode=0)

                with mock.patch.object(harness, "child_inputs"), \
                    mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                        os.fsencode(arg) for arg in expected_init) + b"\0"), \
                    mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                    mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, child]), \
                    mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                    mock.patch.object(harness, "readiness_preflight"), \
                    mock.patch.object(harness._ManagedReadinessReplacement, "_owned_identity"), \
                    mock.patch.object(harness._ManagedReadinessReplacement, "wait", replaced), \
                    mock.patch.object(harness, "evidence", side_effect=[True] * 5
                                      + [mode != "missing-marker"]
                                      + ([True] * 7 if mode == "success" else [])) as evidence, \
                    mock.patch.object(harness.subprocess, "run", side_effect=stage):
                    if mode == "timeout":
                        with self.assertRaises(harness.subprocess.TimeoutExpired):
                            harness.bus_child(root, endpoint, worker)
                    else:
                        self.assertEqual(harness.bus_child(root, endpoint, worker),
                                         int(mode != "success"))
                expected = [
                    harness.TEST_NAME, harness.INTERRUPTIONS_TEST_NAME,
                    harness.PENDING_TEST_NAME, harness.READINESS_TEST_NAME,
                    harness.RUNTIME_TEST_NAME, harness.FILE_IMPORT_TEST_NAME,
                ]
                if mode == "success":
                    expected.extend((FILE_PACKAGE_SELECTOR, FILE_IO_SELECTOR, FILE_INTENT_SELECTOR,
                                     FILE_CRASH_SELECTOR, FILE_LOSS_SELECTOR,
                                     FILE_REJECTION_SELECTOR, FILE_READINESS_SELECTOR))
                self.assertEqual(launched, expected)
                self.assertEqual(evidence.call_count,
                                 5 if mode in ("failure", "timeout") else
                                 6 if mode == "missing-marker" else 13)
                latest.terminate.assert_called_once_with()
                latest.wait.assert_called_once_with(timeout=5)
                daemon.terminate.assert_not_called()
                daemon.kill.assert_not_called()
                child.kill.assert_not_called()

    def test_file_package_zero_exit_requires_fresh_exact_record_and_retains_cleanup(self) -> None:
        self.assert_file_stage_requires_fresh_record(file_io=False)

    def test_file_io_zero_exit_requires_fresh_exact_record_and_retains_cleanup(self) -> None:
        self.assert_file_stage_requires_fresh_record(file_io=True)

    def test_file_intent_zero_exit_requires_fresh_exact_record_and_retains_cleanup(self) -> None:
        self.assert_file_stage_requires_fresh_record(file_intent=True)

    def test_file_crash_zero_exit_requires_fresh_exact_record_and_retains_cleanup(self) -> None:
        self.assert_file_stage_requires_fresh_record(file_crash=True)

    def test_file_loss_zero_exit_requires_fresh_exact_record_and_retains_cleanup(self) -> None:
        self.assert_file_stage_requires_fresh_record(file_loss=True)

    def test_file_rejection_zero_exit_requires_fresh_exact_record_and_retains_cleanup(self) -> None:
        self.assert_file_stage_requires_fresh_record(file_rejection=True)

    def test_file_readiness_zero_exit_requires_fresh_exact_record_and_retains_cleanup(self) -> None:
        self.assert_file_stage_requires_fresh_record(file_readiness=True)

    def assert_file_stage_requires_fresh_record(
            self, *, file_io: bool = False, file_intent: bool = False,
            file_crash: bool = False, file_loss: bool = False,
            file_rejection: bool = False, file_readiness: bool = False) -> None:
        # Earlier stages are governance mocks; only the new stage's record is
        # validated here through the real bounded descriptor reader.
        selected = (FILE_READINESS_SELECTOR if file_readiness else
                    FILE_REJECTION_SELECTOR if file_rejection else FILE_LOSS_SELECTOR if file_loss
                    else FILE_CRASH_SELECTOR if file_crash
                    else FILE_INTENT_SELECTOR if file_intent
                    else FILE_IO_SELECTOR if file_io else FILE_PACKAGE_SELECTOR)
        record = (FILE_READINESS_RECORD if file_readiness else
                  FILE_REJECTION_RECORD if file_rejection else FILE_LOSS_RECORD if file_loss
                  else FILE_CRASH_RECORD if file_crash
                  else FILE_INTENT_RECORD if file_intent
                  else FILE_IO_RECORD if file_io else FILE_PACKAGE_RECORD)
        control = (FILE_READINESS_CONTROL if file_readiness else
                   FILE_REJECTION_CONTROL if file_rejection else FILE_LOSS_CONTROL if file_loss
                   else FILE_CRASH_CONTROL if file_crash
                   else FILE_INTENT_CONTROL if file_intent
                   else FILE_IO_CONTROL if file_io else FILE_PACKAGE_CONTROL)
        option = ("file_readiness" if file_readiness else
                  "file_rejection" if file_rejection else "file_loss" if file_loss
                  else "file_crash" if file_crash
                  else "file_intent" if file_intent
                  else "file_io" if file_io else "file_package")
        prefix = ("FILE_READINESS_" if file_readiness else
                  "FILE_REJECTION_" if file_rejection else "FILE_LOSS_" if file_loss
                  else "FILE_CRASH_" if file_crash
                  else "FILE_INTENT_" if file_intent
                  else "FILE_IO_" if file_io else "FILE_PACKAGE_")
        prior = (12 if file_readiness else 11 if file_rejection else 10 if file_loss else 9 if file_crash
                 else 8 if file_intent else 7 if file_io else 6)
        budget = 360 if file_intent or file_crash or file_loss or file_rejection or file_readiness else 300
        real_evidence = harness.evidence
        modes = ("success", "failure", "missing-marker", "malformed", "mode",
                 "symlink", "hardlink", "fifo", "timeout", "spawn-error")
        for mode in modes:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as value:
                root = self.root(value)
                (root / "runtime").mkdir(mode=0o700)
                endpoint, worker = root / "endpoint", root / "worker"
                expected_init = [sys.executable, str(Path(harness.__file__).resolve()),
                                 "--namespace-child", str(root), str(endpoint), str(worker)]
                daemon, child, latest = (mock.Mock(name=name) for name in
                                         ("original", "ready-test", "latest"))
                daemon.stdin = mock.Mock()
                child.poll.return_value = 0
                latest.poll.return_value = None
                latest.wait.return_value = 0
                launched = []

                def replaced(manager, test, *, timeout_seconds):
                    self.assertIs(manager.process, daemon)
                    self.assertIs(test, child)
                    self.assertEqual(timeout_seconds, 300)
                    manager.process = latest
                    launched.append(harness.READINESS_TEST_NAME)
                    return 0

                def stage(command, **kwargs):
                    selector = command[2]
                    launched.append(selector)
                    if selector != selected:
                        self.assertNotIn(control, kwargs["env"])
                        return mock.Mock(returncode=0)
                    self.assertEqual(command, [str(endpoint), "--exact", selected,
                                               "--test-threads=1"])
                    self.assertEqual(kwargs["timeout"], budget)
                    self.assertEqual(kwargs["env"],
                                     harness.test_environment(root, worker, **{option: True}))
                    for stream in ("stdin", "stdout", "stderr"):
                        self.assertEqual(kwargs[stream], harness.subprocess.DEVNULL)
                    latest.terminate.assert_not_called()
                    latest.wait.assert_not_called()
                    name, payload = record
                    marker = root / "tests" / name
                    self.assertFalse(os.path.lexists(marker))
                    if mode == "timeout":
                        raise harness.subprocess.TimeoutExpired("fixed", budget)
                    if mode == "spawn-error":
                        raise OSError(errno.EIO, "fixed fixture failure")
                    if mode == "missing-marker":
                        return mock.Mock(returncode=0)
                    if mode == "fifo":
                        os.mkfifo(marker, 0o600)
                    elif mode == "symlink":
                        target = root / "package-target"
                        target.write_bytes(payload)
                        target.chmod(0o600)
                        marker.symlink_to(target)
                    else:
                        marker.write_bytes(payload + b"invalid" if mode == "malformed" else payload)
                        marker.chmod(0o644 if mode == "mode" else 0o600)
                        if mode == "hardlink":
                            (root / "package-alias").hardlink_to(marker)
                    return mock.Mock(returncode=int(mode == "failure"))

                def inspect_record(observed_root, **kwargs):
                    self.assertEqual(observed_root, root)
                    if kwargs.get(option):
                        return real_evidence(observed_root, **kwargs)
                    return True

                with mock.patch.object(harness, "child_inputs"), \
                    mock.patch.object(harness.Path, "read_bytes", return_value=b"\0".join(
                        os.fsencode(arg) for arg in expected_init) + b"\0"), \
                    mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                    mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, child]), \
                    mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                    mock.patch.object(harness, "readiness_preflight"), \
                    mock.patch.object(harness._ManagedReadinessReplacement, "_owned_identity"), \
                    mock.patch.object(harness._ManagedReadinessReplacement, "wait", replaced), \
                    mock.patch.object(harness, "evidence", side_effect=inspect_record) as evidence, \
                    mock.patch.object(harness.subprocess, "run", side_effect=stage), \
                    mock.patch("builtins.print") as printed:
                    if mode in ("timeout", "spawn-error"):
                        expected_error = (harness.subprocess.TimeoutExpired if mode == "timeout"
                                          else OSError)
                        with self.assertRaises(expected_error):
                            harness.bus_child(root, endpoint, worker)
                    else:
                        self.assertEqual(harness.bus_child(root, endpoint, worker),
                                         int(mode != "success"))
                expected = [harness.TEST_NAME, harness.INTERRUPTIONS_TEST_NAME,
                    harness.PENDING_TEST_NAME, harness.READINESS_TEST_NAME, harness.RUNTIME_TEST_NAME,
                    harness.FILE_IMPORT_TEST_NAME, FILE_PACKAGE_SELECTOR]
                if file_io or file_intent or file_crash or file_loss or file_rejection or file_readiness or mode == "success":
                    expected.append(FILE_IO_SELECTOR)
                if file_intent or file_crash or file_loss or file_rejection or file_readiness or mode == "success":
                    expected.append(FILE_INTENT_SELECTOR)
                if file_crash or file_loss or file_rejection or file_readiness or mode == "success":
                    expected.append(FILE_CRASH_SELECTOR)
                if file_loss or file_rejection or file_readiness or mode == "success":
                    expected.append(FILE_LOSS_SELECTOR)
                if file_rejection or file_readiness or mode == "success":
                    expected.append(FILE_REJECTION_SELECTOR)
                if file_readiness or mode == "success":
                    expected.append(FILE_READINESS_SELECTOR)
                self.assertEqual(launched, expected)
                self.assertEqual(evidence.call_count,
                                 prior if mode in ("failure", "timeout", "spawn-error") else
                                 13 if mode == "success" else prior + 1)
                labels = ["NATIVE_MANAGED_DISPATCH_" + suffix for suffix in (
                    "BUS_READY", "CUSTODY_READY", "EVIDENCE_OK", "INTERRUPTIONS_EVIDENCE_OK",
                    "PENDING_IPC_EVIDENCE_OK", "READINESS_EVIDENCE_OK", "RUNTIME_LOSS_EVIDENCE_OK",
                    "FILE_IMPORT_EVIDENCE_OK")]
                if file_io or file_intent or file_crash or file_loss or file_rejection or file_readiness:
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_PACKAGE_EVIDENCE_OK")
                if file_intent or file_crash or file_loss or file_rejection or file_readiness:
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_IO_EVIDENCE_OK")
                if file_crash or file_loss or file_rejection or file_readiness:
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_INTENT_EVIDENCE_OK")
                if file_loss or file_rejection or file_readiness:
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_CRASH_EVIDENCE_OK")
                if file_rejection or file_readiness:
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_LOSS_EVIDENCE_OK")
                if file_readiness:
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_REJECTION_OK")
                if mode not in ("timeout", "spawn-error"):
                    suffix = ("OK" if file_rejection and mode == "success" else
                              "FAIL" if file_rejection else
                              "EVIDENCE_OK" if mode == "success" else
                              "TEST_FAILED" if mode == "failure" else "EVIDENCE_INVALID")
                    labels.append("NATIVE_MANAGED_DISPATCH_" + prefix + suffix)
                if not file_io and not file_intent and not file_crash and not file_loss and not file_rejection and not file_readiness and mode == "success":
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_IO_EVIDENCE_OK")
                if not file_intent and not file_crash and not file_loss and not file_rejection and not file_readiness and mode == "success":
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_INTENT_EVIDENCE_OK")
                if not file_crash and not file_loss and not file_rejection and not file_readiness and mode == "success":
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_CRASH_EVIDENCE_OK")
                if not file_loss and not file_rejection and not file_readiness and mode == "success":
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_LOSS_EVIDENCE_OK")
                if not file_rejection and not file_readiness and mode == "success":
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_REJECTION_OK")
                if not file_readiness and mode == "success":
                    labels.append("NATIVE_MANAGED_DISPATCH_FILE_READINESS_EVIDENCE_OK")
                self.assertEqual(printed.call_args_list,
                                 [mock.call(label, flush=True) for label in labels])
                latest.terminate.assert_called_once_with()
                latest.wait.assert_called_once_with(timeout=5)
                daemon.terminate.assert_not_called()
                daemon.kill.assert_not_called()
                daemon.wait.assert_not_called()
                child.kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
