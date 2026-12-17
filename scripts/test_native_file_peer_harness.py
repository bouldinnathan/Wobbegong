from __future__ import annotations

import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import run_native_file_peer_tests as harness


def head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    if value <= 0xff:
        return bytes([(major << 5) | 24, value])
    if value <= 0xffff:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    if value <= 0xffffffff:
        return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + value.to_bytes(8, "big")


def bstr(value: bytes) -> bytes:
    return head(2, len(value)) + value


def package(*, schema: int = 30, profile: int = 8, handle: bytes = b"h" * 16,
            expiry: int = 1, encapsulated: bytes = b"k" * 32,
            ciphertext: bytes = b"c" * 17) -> bytes:
    return (head(5, 6) + head(0, 0) + head(0, schema)
            + head(0, 1) + head(0, profile)
            + head(0, 2) + bstr(handle)
            + head(0, 3) + head(0, expiry)
            + head(0, 4) + bstr(encapsulated)
            + head(0, 5) + bstr(ciphertext))


class NativeFilePeerHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        capture = contextlib.redirect_stdout(io.StringIO())
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)

    def private_root(self) -> Path:
        root = Path(tempfile.mkdtemp(prefix="wbg-file-peer-unit-")).resolve()
        for name in ("data", "config", "cache", "state", "runtime", "tests"):
            (root / name).mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, root, True)
        return root

    @staticmethod
    def public_blob(seed: int) -> bytes:
        history, invite, prekey = b"history", b"invite", b"prekey"
        return (b"WBGPUB02" + bytes([seed]) * 32 + bytes([seed + 1]) * 32
                + len(history).to_bytes(4, "big") + history
                + len(invite).to_bytes(2, "big") + invite
                + len(prekey).to_bytes(2, "big") + prekey)

    def write(self, root: Path, name: str, data: bytes) -> None:
        harness.peer.write_record(root, name, data, max(len(data), 32))

    def complete(self, root: Path, stage: int) -> None:
        name, payload = harness.marker(stage)
        self.write(root, name, payload)

    def test_fixed_contract_is_exact(self) -> None:
        expected = (
            "native_file_peer_initialize_sender", "native_file_peer_initialize_receiver",
            "native_file_peer_pin_sender", "native_file_peer_pin_receiver",
            "native_file_peer_send", "native_file_peer_receive",
            "native_file_peer_apply_ack", "native_file_peer_retry_send",
            "native_file_peer_retry_receive", "native_file_peer_retry_ack",
        )
        self.assertEqual(harness.ROLES, (0, 1, 0, 1, 0, 1, 0, 0, 1, 0))
        self.assertEqual(harness.ARTIFACT_NAMES,
                         ("endpoint-file-peer-tests", "carrier-worker"))
        self.assertEqual(harness.DIGEST_KEYS, (
            "WOBBEGONG_FILE_PEER_ENDPOINT_SHA256",
            "WOBBEGONG_FILE_PEER_WORKER_SHA256",
        ))
        self.assertEqual(harness.TEST_PREFIX, harness.peer.TEST_PREFIX + "file_tests::")
        for stage, name in enumerate(expected):
            self.assertEqual(harness.fixed_selector(stage), harness.TEST_PREFIX + name)
            self.assertEqual(harness.marker(stage),
                             (f"file-peer-stage-{stage:02}.ready",
                              f"native-file-peer-stage-{stage:02}-v1\n".encode()))
        for invalid in (-1, 10, True, False, "0", 1.0):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                harness.fixed_selector(invalid)

    def test_outputs_and_couriers_are_exact_and_exclude_local_proofs(self) -> None:
        self.assertEqual(harness.OUTPUTS, (
            ("peer-public.v1.bin",), ("peer-public.v1.bin",), (), (),
            ("peer-send-proof.v1.bin", "peer-send.v1.bin", "file-peer-send.wbg"),
            ("peer-receive-proof.v1.bin", "peer-ack.v1.bin", "file-peer-ack.wbg"),
            ("peer-ack-proof.v1.bin",), ("file-peer-send-retry.wbg",),
            ("file-peer-ack-retry.wbg",), (),
        ))
        self.assertEqual(harness.COURIERS, {
            4: (0, "file-peer-send.wbg", 1, "file-peer-incoming.wbg"),
            5: (1, "file-peer-ack.wbg", 0, "file-peer-ack-incoming.wbg"),
            7: (0, "file-peer-send-retry.wbg", 1, "file-peer-incoming-retry.wbg"),
            8: (1, "file-peer-ack-retry.wbg", 0, "file-peer-ack-retry-incoming.wbg"),
        })
        copied = {mapping[3] for mapping in harness.COURIERS.values()}
        self.assertFalse(any("proof" in name or name.endswith(".bin") for name in copied))

    def test_validate_inputs_requires_two_exact_private_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            root.chmod(0o700)
            endpoint, worker = (root / name for name in harness.ARTIFACT_NAMES)
            endpoint.write_bytes(b"endpoint")
            worker.write_bytes(b"worker")
            with mock.patch.object(harness.managed, "validate_artifact",
                                   side_effect=[endpoint, worker]) as validate:
                self.assertEqual(harness.validate_inputs(root, "a" * 64, "b" * 64),
                                 (endpoint, worker))
            self.assertEqual(validate.call_args_list, [
                mock.call(endpoint, "a" * 64), mock.call(worker, "b" * 64),
            ])
            (root / "extra").write_bytes(b"x")
            with self.assertRaises(ValueError):
                harness.validate_inputs(root, "a" * 64, "b" * 64)

    def test_schema30_package_is_accepted_with_fixed_caller_ceiling(self) -> None:
        data = package()
        self.assertIsNone(harness.encrypted_package(data))
        with mock.patch.object(harness.file_wire, "decode",
                               wraps=harness.file_wire.decode) as decode:
            harness.encrypted_package(data)
        decode.assert_called_once_with(data, max_bytes=66_560)

    def test_package_rejects_wrong_truncated_tampered_and_noncanonical_shapes(self) -> None:
        valid = package()
        invalid = (
            b"", valid[:-1], valid + b"trailer", package(schema=31), package(profile=1),
            package(handle=bytes(16)), package(expiry=0), package(encapsulated=bytes(32)),
            package(ciphertext=b"x" * 16), package(ciphertext=b"x" * 66_500),
            b"\xbf" + valid[1:] + b"\xff",
            b"\xa6\x18\x00" + valid[2:],
        )
        for value in invalid:
            with self.subTest(size=len(value)), self.assertRaises(ValueError):
                harness.encrypted_package(value)
        for decoded in (
            harness.file_wire.PhysicalFileBundle(14, 1, memoryview(bytes(16)), 1, (),
                                                 memoryview(bytes(32)), memoryview(bytes(32))),
            harness.file_wire.FilePackagePayload(
                31, 8,
                harness.file_wire.PhysicalFileBundle(
                    14, 1, memoryview(bytes(16)), 1, (), memoryview(bytes(32)),
                    memoryview(bytes(32))),
                (),
            ),
        ):
            with mock.patch.object(harness.file_wire, "decode", return_value=decoded), \
                    self.assertRaises(ValueError):
                harness.encrypted_package(valid)

    def test_public_exchange_uses_new_completion_records(self) -> None:
        roots = (self.private_root(), self.private_root())
        records = (self.public_blob(1), self.public_blob(3))
        for root, data in zip(roots, records, strict=True):
            self.write(root, "peer-public.v1.bin", data)
        old_name, old_payload = harness.peer.marker(0)
        self.write(roots[0], old_name, old_payload)
        with self.assertRaises(ValueError):
            harness.courier(roots, 1)
        self.complete(roots[0], 0)
        self.complete(roots[1], 1)
        harness.courier(roots, 1)
        for index, root in enumerate(roots):
            imported = harness.peer.read_record(root, "peer-import.v1.bin", harness.peer.MAX_PUBLIC)
            self.assertEqual(imported, records[1 - index])
            self.assertEqual(harness.peer.read_record(root, "peer-root.v1.bin", 32),
                             records[1 - index][8:40])

    def test_every_package_courier_moves_only_the_canonical_package(self) -> None:
        for stage, (source, source_name, target, destination) in harness.COURIERS.items():
            with self.subTest(stage=stage):
                roots = (self.private_root(), self.private_root())
                self.complete(roots[source], stage)
                data = package(ciphertext=bytes([stage]) * 17)
                self.write(roots[source], source_name, data)
                self.write(roots[source], "peer-send-proof.v1.bin", b"local proof")
                self.write(roots[source], "snapshot.bin", b"local snapshot")
                before = {path.name for path in (roots[target] / "tests").iterdir()}
                harness.courier(roots, stage)
                after = {path.name for path in (roots[target] / "tests").iterdir()}
                self.assertEqual(after - before, {destination})
                self.assertEqual(harness.peer.read_record(roots[target], destination,
                                                          harness.MAX_PACKAGE), data)
                with self.assertRaises(OSError):
                    harness.courier(roots, stage)

    def test_courier_refuses_nonpackage_and_missing_completion(self) -> None:
        roots = (self.private_root(), self.private_root())
        self.write(roots[0], "file-peer-send.wbg", b"WBGSEA01" + b"x" * 64)
        with self.assertRaises(ValueError):
            harness.courier(roots, 4)
        self.complete(roots[0], 4)
        with self.assertRaises(ValueError):
            harness.courier(roots, 4)

    def test_private_environment_scrubs_controls_and_worker_override(self) -> None:
        root = self.private_root()
        poison = {
            "WOBBEGONG_RUN_NATIVE_FILE_PEER_TEST": "ambient",
            "WOBBEGONG_PROXY_WORKER_ARTIFACT": "/ambient/worker",
            harness.DIGEST_KEYS[0]: "a" * 64,
            harness.DIGEST_KEYS[1]: "b" * 64,
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/ambient",
        }
        with mock.patch.dict(os.environ, poison, clear=False):
            environment = harness.managed.private_env(root)
        for name in poison:
            self.assertNotIn(name, environment)
        self.assertEqual(environment["XDG_RUNTIME_DIR"], str(root / "runtime"))

    def test_stage_context_refuses_stale_output_and_wrong_artifacts(self) -> None:
        root = self.private_root()
        endpoint, worker = Path("/private/endpoint"), Path("/private/worker")
        # Satisfy prior-stage checks so this actually reaches the stale-output
        # guard, rather than passing because initialization was missing.
        self.complete(root, 0)
        self.complete(root, 2)
        self.write(root, harness.OUTPUTS[4][0], b"stale")
        with mock.patch.object(harness.managed, "pre_bus_context", return_value=True), \
                mock.patch.object(harness, "validate_inputs", return_value=(endpoint, worker)):
            with self.assertRaisesRegex(ValueError, "preexisting evidence refused"):
                harness.stage_context(root, endpoint, worker, 4, before_bus=True)
        with mock.patch.object(harness.managed, "pre_bus_context", return_value=True), \
                mock.patch.object(harness, "validate_inputs",
                                  return_value=(endpoint, Path("/wrong"))):
            with self.assertRaises(ValueError):
                harness.stage_context(root, endpoint, worker, 0, before_bus=True)

    def test_namespace_commands_include_both_artifacts_and_canonical_stage(self) -> None:
        command = harness.init_command(Path("/r"), Path("/endpoint"), Path("/worker"), 3)
        self.assertEqual(command[-5:], ["--namespace-child", "/r", "/endpoint", "/worker", "3"])
        outer = harness.namespace_command(Path("/r"), Path("/endpoint"), Path("/worker"), 3)
        self.assertEqual(outer[:3], ["/usr/bin/unshare", "--user", "--map-current-user"])
        self.assertIn("--kill-child", outer)

    def test_bus_child_uses_exact_selector_controls_worker_and_null_stdio(self) -> None:
        root, endpoint, worker = Path("/private/root"), Path("/private/e"), Path("/private/w")
        daemon = mock.Mock()
        daemon.stdin = mock.Mock()
        daemon.poll.return_value = 0
        result = mock.Mock(returncode=0)
        with mock.patch.object(harness, "stage_context"), \
                mock.patch.object(harness.namespaces, "bounded_proc", return_value=b"expected\0"), \
                mock.patch.object(harness, "init_command", return_value=["expected"]), \
                mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
                mock.patch.object(harness.custody, "_control_socket_path_fits", return_value=True), \
                mock.patch.object(Path, "mkdir"), \
                mock.patch.object(harness.managed, "private_env", return_value={}), \
                mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
                mock.patch.object(harness.subprocess, "Popen", return_value=daemon), \
                mock.patch.object(harness.subprocess, "run", return_value=result) as run:
            self.assertEqual(harness.bus_child(root, endpoint, worker, 6), 0)
        call = run.call_args
        self.assertEqual(call.args[0], [str(endpoint), "--exact", harness.fixed_selector(6),
                                        "--test-threads=1"])
        self.assertEqual(call.kwargs["env"]["WOBBEGONG_RUN_NATIVE_FILE_PEER_TEST"], "1")
        self.assertEqual(call.kwargs["env"]["WOBBEGONG_RUN_NATIVE_RECOVERY_TEST"], "1")
        self.assertEqual(call.kwargs["env"]["WOBBEGONG_PROXY_WORKER_ARTIFACT"], str(worker))
        for stream in ("stdin", "stdout", "stderr"):
            self.assertEqual(call.kwargs[stream], harness.subprocess.DEVNULL)

    def test_run_stage_reaps_before_completion_credit(self) -> None:
        events: list[str] = []
        child = mock.Mock(status=0)
        child.child.pid = 42
        child.observe_init.side_effect = lambda: events.append("observe")
        child.stop_and_reap.side_effect = lambda: events.append("reap")
        child.proven_dead.side_effect = lambda: events.append("dead") or True
        with mock.patch.object(harness, "FilePeerNamespace", return_value=child), \
                mock.patch.object(harness, "record_path", return_value=Path("/record")), \
                mock.patch.object(harness.os.path, "lexists", return_value=False), \
                mock.patch.object(harness.custody, "_wait_unreaped",
                                  side_effect=lambda *_: events.append("wait")), \
                mock.patch.object(harness, "completed",
                                  side_effect=lambda *_: events.append("complete") or True):
            harness.run_stage(Path("/r"), Path("/e"), Path("/w"), 0, {}, [])
        self.assertLess(events.index("reap"), events.index("complete"))

    def test_campaign_validates_both_artifacts_and_all_records_before_cleanup(self) -> None:
        roots = [Path("/role0"), Path("/role1")]
        children = []

        def stage(_root, _endpoint, _worker, _stage, _environment, owned):
            child = mock.Mock()
            child.proven_dead.return_value = True
            children.append(child)
            owned.append(child)

        with mock.patch.object(harness, "prepare_root", side_effect=roots), \
                mock.patch.object(harness, "run_stage", side_effect=stage) as run, \
                mock.patch.object(harness, "validate_inputs",
                                  return_value=(Path("/artifacts/e"), Path("/artifacts/w"))) as validate, \
                mock.patch.object(harness, "completed", return_value=True) as completed, \
                mock.patch.object(harness, "courier") as courier, \
                mock.patch.object(harness.shutil, "rmtree") as remove:
            harness.campaign(Path("/artifacts/e"), Path("/artifacts/w"), "a" * 64, "b" * 64)
        self.assertEqual(run.call_count, 10)
        self.assertEqual(validate.call_count, 11)
        self.assertEqual(completed.call_count, 10)
        self.assertEqual([call.args[1] for call in courier.call_args_list], [1, 4, 5, 7, 8])
        self.assertEqual(remove.call_args_list, [mock.call(roots[0]), mock.call(roots[1])])
        self.assertEqual([child.close_observation.call_count for child in children], [1] * 10)

    def test_campaign_failure_or_unproven_child_retains_allocated_roots(self) -> None:
        for dead in (True, False):
            roots = [Path(f"/role0-{dead}"), Path(f"/role1-{dead}")]
            child = mock.Mock()
            child.proven_dead.return_value = dead

            def fail(*args):
                args[-1].append(child)
                raise ValueError("native campaign refused")

            with self.subTest(dead=dead), \
                    mock.patch.object(harness, "prepare_root", side_effect=roots), \
                    mock.patch.object(harness, "run_stage", side_effect=fail), \
                    mock.patch.object(harness.shutil, "rmtree") as remove:
                with self.assertRaises(ValueError):
                    harness.campaign(Path("/e"), Path("/w"), "a" * 64, "b" * 64)
            remove.assert_not_called()
            child.close_observation.assert_called_once_with()

    def test_main_requires_both_pinned_tools_and_rejects_internal_arguments(self) -> None:
        with mock.patch.object(harness, "validate_inputs", return_value=(Path("/e"), Path("/w"))), \
                mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_DFL), \
                mock.patch.object(harness.managed, "fixed_tool", side_effect=[True, False]) as fixed, \
                mock.patch.object(harness.shutil, "which", return_value="/tool"), \
                mock.patch.object(harness, "campaign") as campaign:
            self.assertEqual(harness.main(["--artifact-dir", "/private/artifacts",
                                           "--endpoint-sha256", "a" * 64,
                                           "--worker-sha256", "b" * 64]), 1)
        campaign.assert_not_called()
        self.assertEqual(fixed.call_args_list, [
            mock.call(Path("/usr/bin/unshare"), harness.managed.UNSHARE_SHA256),
            mock.call(Path("/usr/bin/bwrap"), harness.managed.BWRAP_SHA256),
        ])
        self.assertEqual(harness.main(["--namespace-child", "/r", "/e", "/w", "10"]), 1)
        self.assertEqual(harness.main(["--bus-child", "/r", "/e", "/w", "01"]), 1)


if __name__ == "__main__":
    unittest.main()
