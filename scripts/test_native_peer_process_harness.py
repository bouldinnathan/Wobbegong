import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import run_native_peer_process_tests as harness


class PeerProcessHarnessTests(unittest.TestCase):
    @staticmethod
    def public_blob(seed=1, history=b"h", invite=b"i", prekey=b"p", magic=b"WBGPUB02"):
        return (magic + bytes([seed]) * 32 + bytes([seed + 1]) * 32
                + len(history).to_bytes(4, "big") + history
                + len(invite).to_bytes(2, "big") + invite
                + len(prekey).to_bytes(2, "big") + prekey)

    def setUp(self):
        # Mock campaign labels are not native execution evidence.
        capture = contextlib.redirect_stdout(io.StringIO())
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)

    def private_root(self):
        root = Path(tempfile.mkdtemp())
        for name in ("data", "config", "cache", "state", "runtime", "tests"):
            (root / name).mkdir(mode=0o700)
        return root

    def test_fixed_selectors_markers_roles_and_outputs_are_exact(self):
        expected = (
            "native_peer_initialize_sender", "native_peer_initialize_receiver",
            "native_peer_pin_sender", "native_peer_pin_receiver", "native_peer_send",
            "native_peer_receive", "native_peer_apply_ack", "native_peer_retry_send",
            "native_peer_retry_receive", "native_peer_retry_ack")
        self.assertEqual(len(harness.TESTS), 10)
        self.assertEqual(harness.ROLES, (0, 1, 0, 1, 0, 1, 0, 0, 1, 0))
        for index in range(10):
            self.assertTrue(harness.fixed_selector(index).endswith(expected[index]))
            name, payload = harness.marker(index)
            self.assertEqual(name, f"peer-stage-{index:02}.ready")
            self.assertEqual(payload, f"native-peer-stage-{index:02}-v1\n".encode())
        with self.assertRaises(ValueError):
            harness.fixed_selector(-1)
        with self.assertRaises(ValueError):
            harness.marker(10)
        for invalid in (True, False, "0", 0.0, 10):
            with self.assertRaises(ValueError):
                harness.fixed_selector(invalid)

    def test_validate_inputs_requires_private_single_artifact(self):
        with tempfile.TemporaryDirectory() as value:
            root = Path(value) / "inputs"
            root.mkdir(mode=0o700)
            artifact = root / harness.ARTIFACT
            artifact.write_bytes(b"x")
            with mock.patch.object(harness.managed, "validate_artifact", return_value=artifact) as validate:
                self.assertEqual(harness.validate_inputs(root, "a" * 64), artifact)
                validate.assert_called_once_with(artifact, "a" * 64)
            (root / "extra").write_bytes(b"x")
            with self.assertRaises(ValueError):
                harness.validate_inputs(root, "a" * 64)

    def test_validate_inputs_rejects_symlink_wrong_mode_and_noncanonical(self):
        with tempfile.TemporaryDirectory() as value:
            parent = Path(value)
            root = parent / "inputs"
            root.mkdir(mode=0o700)
            real = parent / "real"
            real.write_bytes(b"x")
            (root / harness.ARTIFACT).symlink_to(real)
            with self.assertRaises(ValueError):
                harness.validate_inputs(root, "a" * 64)
            (root / harness.ARTIFACT).unlink()
            (root / harness.ARTIFACT).write_bytes(b"x")
            root.chmod(0o755)
            with self.assertRaises(ValueError):
                harness.validate_inputs(root, "a" * 64)

    def test_record_bounds_and_fixed_private_shape(self):
        root = self.private_root()
        self.addCleanup(shutil.rmtree, root)
        harness.write_record(root, "small", b"abc", 8)
        self.assertEqual(harness.read_record(root, "small", 8), b"abc")
        with self.assertRaises(ValueError):
            harness.read_record(root, "small", 0)
        with self.assertRaises(ValueError):
            harness.write_record(root, "bad", b"", 8)
        with self.assertRaises(ValueError):
            harness.record_path(root, "../escape")
        with self.assertRaises(ValueError):
            harness.record_path(root, "")
        empty = root / "tests" / "empty"
        empty.write_bytes(b"")
        empty.chmod(0o600)
        with self.assertRaises(ValueError):
            harness.read_record(root, "empty", 8)
        oversized = root / "tests" / "oversized"
        oversized.write_bytes(b"x" * 9)
        oversized.chmod(0o600)
        with self.assertRaises(ValueError):
            harness.read_record(root, "oversized", 8)
        wrong_mode = root / "tests" / "wrong-mode"
        wrong_mode.write_bytes(b"abc")
        wrong_mode.chmod(0o644)
        with self.assertRaises(ValueError):
            harness.read_record(root, "wrong-mode", 8)
        fifo = root / "tests" / "fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            harness.read_record(root, "fifo", 8)

    def test_record_refuses_hardlink_and_symlink(self):
        root = self.private_root()
        self.addCleanup(shutil.rmtree, root)
        source = root / "tests" / "source"
        source.write_bytes(b"abc")
        source.chmod(0o600)
        os.link(source, root / "tests" / "linked")
        with self.assertRaises(ValueError):
            harness.read_record(root, "linked", 8)
        (root / "tests" / "linked").unlink()
        (root / "tests" / "linked").symlink_to(source)
        with self.assertRaises(OSError):
            harness.read_record(root, "linked", 8)

    def test_public_and_sealed_structural_bounds(self):
        public = self.public_blob()
        self.assertEqual(harness.public_record(public), bytes([1]) * 32)
        sealed = bytearray(50)
        sealed[:8] = b"WBGSEA01"
        sealed[8:40] = b"p" * 32
        sealed[40:44] = (6).to_bytes(4, "big")
        self.assertIsNone(harness.sealed_record(bytes(sealed)))
        with self.assertRaises(ValueError):
            harness.public_record(public[:-1])
        zero = bytearray(sealed)
        zero[8:40] = bytes(32)
        with self.assertRaises(ValueError):
            harness.sealed_record(bytes(zero))

    def test_public_and_sealed_reject_wrong_magic_lengths_and_oversize(self):
        public = bytearray(self.public_blob())
        public[:8] = b"BADPUB01"
        with self.assertRaises(ValueError):
            harness.public_record(bytes(public))
        with self.assertRaises(ValueError):
            harness.public_record(self.public_blob(magic=b"WBGPUB01"))
        for history, invite, prekey in ((b"", b"i", b"p"), (b"h", b"", b"p"), (b"h", b"i", b"")):
            with self.assertRaises(ValueError):
                harness.public_record(self.public_blob(history=history, invite=invite, prekey=prekey))
        malformed = bytearray(self.public_blob())
        malformed[72:76] = (2).to_bytes(4, "big")
        with self.assertRaises(ValueError):
            harness.public_record(bytes(malformed))
        malformed = bytearray(self.public_blob())
        malformed[77:79] = (2).to_bytes(2, "big")
        with self.assertRaises(ValueError):
            harness.public_record(bytes(malformed))
        malformed = bytearray(self.public_blob())
        malformed[80:82] = (2).to_bytes(2, "big")
        with self.assertRaises(ValueError):
            harness.public_record(bytes(malformed))
        with self.assertRaises(ValueError):
            harness.public_record(self.public_blob(history=b"h" * 147457))
        with self.assertRaises(ValueError):
            harness.public_record(self.public_blob(invite=b"i" * 513))
        with self.assertRaises(ValueError):
            harness.public_record(self.public_blob(prekey=b"p" * 513))
        with self.assertRaises(ValueError):
            harness.public_record(self.public_blob() + b"trailer")

    def test_public_wrapper_accepts_each_registered_capacity_boundary(self):
        for history, invite, prekey in (
                (b"h" * 147456, b"i", b"p"),
                (b"h", b"i" * 512, b"p"),
                (b"h", b"i", b"p" * 512)):
            value = self.public_blob(history=history, invite=invite, prekey=prekey)
            self.assertLessEqual(len(value), harness.MAX_PUBLIC)
            self.assertEqual(harness.public_record(value), bytes([1]) * 32)
        sealed = bytearray(50)
        sealed[:8] = b"WBGSEA01"
        sealed[8:40] = b"p" * 32
        sealed[40:44] = (5).to_bytes(4, "big")
        with self.assertRaises(ValueError):
            harness.sealed_record(bytes(sealed))
        with self.assertRaises(ValueError):
            harness.sealed_record(b"WBGSEA01" + b"p" * (harness.MAX_SEALED + 1))

    def test_courier_requires_prior_markers_and_copies_bounded_records(self):
        roots = (self.private_root(), self.private_root())
        self.addCleanup(lambda: [shutil.rmtree(root) for root in roots])
        publics = []
        with self.assertRaises(ValueError):
            harness.courier(roots, 1)
        for index, root in enumerate(roots):
            name, payload = harness.marker(index)
            harness.write_record(root, name, payload, len(payload))
            data = self.public_blob(index + 1, invite=bytes([index + 4]), prekey=bytes([index + 5]))
            harness.write_record(root, "peer-public.v1.bin", data, harness.MAX_PUBLIC)
            publics.append(data)
        harness.courier(roots, 1)
        for root in roots:
            imported = harness.read_record(root, "peer-import.v1.bin", harness.MAX_PUBLIC)
            self.assertEqual(imported, publics[1 - roots.index(root)])
            self.assertEqual(harness.read_record(root, "peer-root.v1.bin", 32), imported[8:40])
            self.assertFalse((root / "tests" / "peer-public.v1.bin").samefile(root / "tests" / "peer-import.v1.bin"))

    def test_courier_sealed_route_has_exact_source_and_target(self):
        roots = (self.private_root(), self.private_root())
        self.addCleanup(lambda: [shutil.rmtree(root) for root in roots])
        name, payload = harness.marker(4)
        harness.write_record(roots[0], name, payload, len(payload))
        sealed = b"WBGSEA01" + b"s" * 32 + (6).to_bytes(4, "big") + b"sealed"
        harness.write_record(roots[0], "peer-send.v1.bin", sealed, harness.MAX_SEALED)
        harness.courier(roots, 4)
        self.assertEqual(harness.read_record(roots[1], "peer-incoming.v1.bin", harness.MAX_SEALED), sealed)

    def test_all_sealed_courier_mappings_and_overwrite_refusal(self):
        expected = {
            4: (0, "peer-send.v1.bin", 1, "peer-incoming.v1.bin"),
            5: (1, "peer-ack.v1.bin", 0, "peer-ack-incoming.v1.bin"),
            7: (0, "peer-send-retry.v1.bin", 1, "peer-incoming-retry.v1.bin"),
            8: (1, "peer-ack-retry.v1.bin", 0, "peer-ack-retry-incoming.v1.bin"),
        }
        self.assertEqual(harness.COURIERS, expected)
        for stage, (source, name, target, destination) in expected.items():
            roots = (self.private_root(), self.private_root())
            self.addCleanup(lambda roots=roots: [shutil.rmtree(root) for root in roots])
            marker_name, payload = harness.marker(stage)
            harness.write_record(roots[source], marker_name, payload, len(payload))
            sealed = (b"WBGSEA01" + bytes([stage]) * 32 + (7).to_bytes(4, "big") + b"payload")
            harness.write_record(roots[source], name, sealed, harness.MAX_SEALED)
            for proof in ("peer-send-proof.v1.bin", "peer-receive-proof.v1.bin", "peer-ack-proof.v1.bin"):
                harness.write_record(roots[source], proof, b"local fixture proof", 96)
            harness.courier(roots, stage)
            self.assertEqual(harness.read_record(roots[target], destination, harness.MAX_SEALED), sealed)
            self.assertEqual({path.name for path in (roots[target] / "tests").iterdir()}, {destination})
            with self.assertRaises(OSError):
                harness.courier(roots, stage)

    def test_private_env_scrubs_ambient_flags_and_dbussocket(self):
        root = self.private_root()
        self.addCleanup(shutil.rmtree, root)
        with mock.patch.dict(os.environ, {
                "DBUS_SESSION_BUS_ADDRESS": "unix:path=/ambient",
                "WOBBEGONG_RUN_NATIVE_PEER_PROCESS_TEST": "1",
                "WOBBEGONG_SECRET_CANARY": "opaque",
            }, clear=False):
            env = harness.managed.private_env(root)
        self.assertNotEqual(env.get("DBUS_SESSION_BUS_ADDRESS"), "unix:path=/ambient")
        self.assertNotIn("WOBBEGONG_RUN_NATIVE_PEER_PROCESS_TEST", env)
        self.assertNotIn("WOBBEGONG_SECRET_CANARY", env)
        self.assertEqual(env["XDG_RUNTIME_DIR"], str(root / "runtime"))

    def test_stage_context_rejects_stale_markers(self):
        root = self.private_root()
        self.addCleanup(shutil.rmtree, root)
        endpoint = Path("/private/endpoint-peer-tests")
        marker_name, payload = harness.marker(0)
        harness.write_record(root, marker_name, payload, len(payload))
        with mock.patch.object(harness, "validate_inputs", return_value=endpoint), \
             mock.patch.object(harness.managed, "pre_bus_context", return_value=True):
            with self.assertRaises(ValueError):
                harness.stage_context(root, endpoint, 0, before_bus=True)

    def test_peer_namespace_uses_fixed_command(self):
        process = mock.Mock(pid=44, returncode=0)
        with mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_DFL), \
             mock.patch.object(harness.subprocess, "Popen", return_value=process) as popen:
            peer = harness.PeerNamespace(Path("/r"), Path("/a"), 2, {"X": "Y"})
        command = popen.call_args.args[0]
        self.assertEqual(command[:8], ["/usr/bin/unshare", "--user", "--map-current-user", "--mount",
                                       "--propagation", "private", "--pid", "--fork"])
        self.assertIn("--kill-child", command)
        self.assertEqual(peer.expected_init, harness.init_command(Path("/r"), Path("/a"), 2))

    def test_bus_child_uses_private_environment_and_exact_test_invocation(self):
        root = Path("/private/root")
        endpoint = Path("/private/endpoint")
        daemon = mock.Mock()
        daemon.stdin = mock.Mock()
        daemon.poll.return_value = 0
        completed = mock.Mock(returncode=0)
        with mock.patch.object(harness, "stage_context"), \
             mock.patch.object(harness.namespaces, "bounded_proc", return_value=b"python\0--namespace-child\0"), \
             mock.patch.object(harness, "init_command", return_value=["python", "--namespace-child"]), \
             mock.patch.object(harness.shutil, "which", side_effect=["/daemon", "/gdbus"]), \
             mock.patch.object(harness.managed, "private_env", return_value={"XDG_RUNTIME_DIR": "/private/runtime"}) as env, \
             mock.patch.object(harness.custody, "_control_socket_path_fits", return_value=True), \
             mock.patch.object(Path, "mkdir"), \
             mock.patch.object(harness.custody, "_wait_for_secret_service", return_value=True), \
             mock.patch.object(harness.subprocess, "Popen", return_value=daemon), \
             mock.patch.object(harness.subprocess, "run", return_value=completed) as run:
            result = harness.bus_child(root, endpoint, 3)
        self.assertEqual(result, 0)
        env.assert_called_once_with(root)
        command = run.call_args.args[0]
        self.assertEqual(command[1:], ["--exact", harness.fixed_selector(3), "--test-threads=1"])
        self.assertEqual(run.call_args.kwargs["env"]["WOBBEGONG_RUN_NATIVE_PEER_PROCESS_TEST"], "1")
        self.assertEqual(run.call_args.kwargs["env"]["WOBBEGONG_RUN_NATIVE_RECOVERY_TEST"], "1")

    def test_run_stage_reaps_before_evidence_and_bus_removal(self):
        events = []
        child = mock.Mock(status=0)
        child.observe_init.side_effect = lambda: events.append("observe")
        child.stop_and_reap.side_effect = lambda: events.append("reap")
        child.proven_dead.side_effect = lambda: events.append("dead") or True
        with mock.patch.object(harness, "PeerNamespace", return_value=child), \
             mock.patch.object(harness.custody, "_wait_unreaped", side_effect=lambda *_: events.append("wait")), \
             mock.patch.object(harness, "record_path", return_value=Path("/record")), \
             mock.patch.object(harness, "completed", side_effect=lambda *_: events.append("complete") or True), \
             mock.patch.object(harness.os.path, "lexists", side_effect=lambda path: str(path).endswith("/bus")), \
             mock.patch.object(harness.namespaces, "remove_dead_bus", side_effect=lambda *_: events.append("remove")):
            owned = []
            harness.run_stage(Path("/r"), Path("/e"), 0, {}, owned)
        self.assertLess(events.index("reap"), events.index("complete"))
        self.assertLess(events.index("complete"), events.index("remove"))

    def test_run_stage_zero_exit_missing_completion_or_death_fails_after_reap(self):
        for complete, dead in ((False, True), (True, False)):
            child = mock.Mock(status=0)
            child.proven_dead.return_value = dead
            with self.subTest(complete=complete, dead=dead), \
                 mock.patch.object(harness, "PeerNamespace", return_value=child), \
                 mock.patch.object(harness, "record_path", return_value=Path("/record")), \
                 mock.patch.object(harness.os.path, "lexists", return_value=False), \
                 mock.patch.object(harness.custody, "_wait_unreaped"), \
                 mock.patch.object(harness, "completed", return_value=complete):
                with self.assertRaises(ValueError):
                    harness.run_stage(Path("/r"), Path("/e"), 0, {}, [])
            child.stop_and_reap.assert_called_once_with()

    def test_run_stage_wait_timeout_still_reaps_owned_child(self):
        child = mock.Mock(status=0)
        with mock.patch.object(harness, "PeerNamespace", return_value=child), \
             mock.patch.object(harness, "record_path", return_value=Path("/record")), \
             mock.patch.object(harness.os.path, "lexists", return_value=False), \
             mock.patch.object(harness.custody, "_wait_unreaped",
                               side_effect=harness.subprocess.TimeoutExpired("peer", 1)):
            with self.assertRaises(harness.subprocess.TimeoutExpired):
                harness.run_stage(Path("/r"), Path("/e"), 0, {}, [])
        child.stop_and_reap.assert_called_once_with()

    def test_campaign_runs_ten_fixed_stages_and_couriers(self):
        roots = [Path("/root0"), Path("/root1")]
        stages = []
        children = []
        def stage(root, endpoint, stage, env, owned):
            child = mock.Mock()
            child.proven_dead.return_value = True
            children.append(child)
            owned.append(child)
            stages.append(stage)
        with mock.patch.object(harness, "prepare_root", side_effect=roots), \
             mock.patch.object(harness, "run_stage", side_effect=stage), \
             mock.patch.object(harness, "validate_inputs", return_value=Path("/endpoint")), \
             mock.patch.object(harness, "courier") as courier, \
             mock.patch.object(harness.shutil, "rmtree") as remove, \
             mock.patch.object(harness, "PeerNamespace", return_value=mock.Mock(proven_dead=lambda: True)):
            with contextlib.redirect_stdout(io.StringIO()):
                harness.campaign(Path("/endpoint"), "a" * 64)
        self.assertEqual(stages, list(range(10)))
        self.assertEqual([call.args[1] for call in courier.call_args_list], [1, 4, 5, 7, 8])
        self.assertEqual(remove.call_count, 2)
        self.assertEqual(remove.call_args_list, [mock.call(roots[0]), mock.call(roots[1])])
        self.assertEqual([child.close_observation.call_count for child in children], [1] * 10)

    def test_proven_dead_failed_stage_retains_roots_and_original_failure(self):
        roots = [Path("/root0"), Path("/root1")]
        child = mock.Mock()
        child.proven_dead.return_value = True
        def failed_stage(*args):
            args[-1].append(child)
            raise ValueError("native campaign refused")
        with mock.patch.object(harness, "prepare_root", side_effect=roots), \
             mock.patch.object(harness, "run_stage", side_effect=failed_stage), \
             mock.patch.object(harness.shutil, "rmtree") as remove:
            with self.assertRaisesRegex(ValueError, "^native campaign refused$"):
                harness.campaign(Path("/endpoint"), "a" * 64)
        remove.assert_not_called()
        child.close_observation.assert_called_once_with()

    def test_completion_requires_exact_private_fresh_record(self):
        root = self.private_root()
        self.addCleanup(shutil.rmtree, root)
        name, payload = harness.marker(0)
        self.assertFalse(harness.completed(root, 0))
        harness.write_record(root, name, payload[:-1], len(payload))
        with self.assertRaises(ValueError):
            harness.completed(root, 0)
        (root / "tests" / name).unlink()
        harness.write_record(root, name, payload, len(payload))
        self.assertTrue(harness.completed(root, 0))
        (root / "tests" / name).chmod(0o644)
        with self.assertRaises(ValueError):
            harness.completed(root, 0)

    def test_campaign_retains_both_roots_when_cleanup_proof_fails(self):
        roots = [Path("/root0"), Path("/root1")]
        child = mock.Mock()
        child.proven_dead.return_value = False
        def failed_stage(*args):
            args[-1].append(child)
            raise ValueError("stage failed")
        with mock.patch.object(harness, "prepare_root", side_effect=roots), \
             mock.patch.object(harness, "run_stage", side_effect=failed_stage), \
             mock.patch.object(harness.shutil, "rmtree") as remove:
            with self.assertRaisesRegex(ValueError, "private cleanup unverified"):
                harness.campaign(Path("/endpoint"), "a" * 64)
        remove.assert_not_called()
        child.close_observation.assert_called_once_with()

    def test_campaign_unknown_cleanup_observation_is_fail_closed(self):
        roots = [Path("/root0"), Path("/root1")]
        child = mock.Mock()
        child.proven_dead.side_effect = ValueError("private observation")
        def failed_stage(*args):
            args[-1].append(child)
            raise ValueError("stage failed")
        with mock.patch.object(harness, "prepare_root", side_effect=roots), \
             mock.patch.object(harness, "run_stage", side_effect=failed_stage), \
             mock.patch.object(harness.shutil, "rmtree") as remove:
            with self.assertRaisesRegex(ValueError, "private cleanup unverified"):
                harness.campaign(Path("/endpoint"), "a" * 64)
        remove.assert_not_called()
        child.close_observation.assert_called_once_with()

    def test_main_rejects_missing_inputs_and_invalid_stage(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(harness.main([]), 1)
            self.assertEqual(harness.main(["--namespace-child", "/r", "/e", "99"]), 1)
        self.assertIn("NATIVE_PEER_PROCESS_FAILED", output.getvalue())

    def test_main_requires_fixed_tools_and_sigchld(self):
        with tempfile.TemporaryDirectory() as value:
            root = Path(value) / "inputs"
            root.mkdir(mode=0o700)
            (root / harness.ARTIFACT).write_bytes(b"x")
            with mock.patch.object(harness, "validate_inputs", return_value=Path("/endpoint")), \
                 mock.patch.object(harness.signal, "getsignal", return_value=1), \
                 mock.patch.object(harness.managed, "fixed_tool", return_value=True), \
                 mock.patch.object(harness.shutil, "which", return_value="/tool"):
                self.assertEqual(harness.main(["--artifact-dir", str(root), "--endpoint-sha256", "a" * 64]), 1)


if __name__ == "__main__":
    unittest.main()
