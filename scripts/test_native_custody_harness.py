from __future__ import annotations

import os
import hashlib
from contextlib import redirect_stdout
import io
from pathlib import Path
import stat
import tempfile
import xml.etree.ElementTree as ET
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import run_native_custody_tests as harness


class NativeCustodyHarnessTests(unittest.TestCase):
    def prebuilt_fixture(self):
        temporary = tempfile.TemporaryDirectory()
        directory = Path(temporary.name) / "prebuilt"
        directory.mkdir(mode=0o700)
        payloads = {}
        for name, suffix in (("repository-custody-tests", b"repo"), ("endpoint-custody-tests", b"endpoint")):
            path = directory / name
            path.write_bytes(b"\x7fELFfixture-" + suffix)
            path.chmod(0o700)
            payloads[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        return temporary, directory, payloads

    def test_prebuilt_commands_accept_owned_bounded_elf_files(self) -> None:
        temporary, directory, payloads = self.prebuilt_fixture()
        try:
            commands = harness._prebuilt_commands(
                directory, (payloads["repository-custody-tests"], payloads["endpoint-custody-tests"])
            )
            self.assertEqual(commands, [
                [str((directory / "repository-custody-tests").resolve()), "--test-threads=1"],
                [str((directory / "endpoint-custody-tests").resolve()), "--test-threads=1"],
            ])
        finally:
            temporary.cleanup()

    def test_prebuilt_commands_reject_invalid_directory_and_digest(self) -> None:
        temporary, directory, payloads = self.prebuilt_fixture()
        try:
            good = (payloads["repository-custody-tests"], payloads["endpoint-custody-tests"])
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(Path(directory.name), good)
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory / "missing", good)
            linked = directory.parent / "prebuilt-link"
            linked.symlink_to(directory, target_is_directory=True)
            try:
                with self.assertRaises(ValueError):
                    harness._prebuilt_commands(linked, good)
            finally:
                linked.unlink()
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, ("0" * 64, good[1]))
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, ("A" * 64, good[1]))
        finally:
            temporary.cleanup()

    def test_prebuilt_commands_reject_directory_modes_and_file_shapes(self) -> None:
        temporary, directory, payloads = self.prebuilt_fixture()
        try:
            good = (payloads["repository-custody-tests"], payloads["endpoint-custody-tests"])
            directory.chmod(0o755)
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, good)
            directory.chmod(0o700)
            repo = directory / "repository-custody-tests"
            repo.chmod(0o755)
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, good)
            repo.chmod(0o700)
            repo.unlink()
            repo.symlink_to(directory / "endpoint-custody-tests")
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, good)
        finally:
            temporary.cleanup()

    def test_prebuilt_commands_reject_hardlink_nonelf_and_excessive_file(self) -> None:
        temporary, directory, payloads = self.prebuilt_fixture()
        try:
            good = (payloads["repository-custody-tests"], payloads["endpoint-custody-tests"])
            repo = directory / "repository-custody-tests"
            hardlink = directory / "hardlink"
            hardlink.hardlink_to(repo)
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, good)
            hardlink.unlink()
            repo.write_bytes(b"not-elf")
            payloads = dict(payloads, **{"repository-custody-tests": hashlib.sha256(repo.read_bytes()).hexdigest()})
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, (payloads["repository-custody-tests"], good[1]))
            repo.write_bytes(b"\x7fELFfixture")
            with repo.open("r+b") as oversized_file:
                oversized_file.truncate(harness.MAX_PREBUILT_BYTES + 1)
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, good)
        finally:
            temporary.cleanup()

    def context(self):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        for name in ("data", "config", "cache", "state", "runtime", "tests"):
            (root / name).mkdir(mode=0o700)
        marker = root / "private-marker"
        marker.write_text(harness.MARKER_TEXT, encoding="ascii")
        marker.chmod(0o600)
        return temporary, root, marker

    def valid_context(self):
        temporary, root, marker = self.context()
        env = harness._private_env(root, root / "tests")
        return temporary, root, marker, env

    def test_fixed_commands_have_no_passthrough(self) -> None:
        commands = harness._cargo_commands(True)
        self.assertEqual(commands[0][:5], ["cargo", "test", "--locked", "-p", "wobbegong-secure-repository-linux"])
        self.assertIn("--test", commands[1])
        self.assertIn("native_custody", commands[1])
        self.assertNotIn("--features", commands[0])

    def test_prebuilt_cli_forwards_exact_inputs_without_requiring_cargo(self) -> None:
        temporary, directory, payloads = self.prebuilt_fixture()
        try:
            args = ["--offline", "--prebuilt-test-dir", str(directory),
                    "--repository-sha256", payloads["repository-custody-tests"],
                    "--endpoint-sha256", payloads["endpoint-custody-tests"]]
            with mock.patch.object(harness, "_which", side_effect=lambda name: None if name == "cargo" else "tool"), mock.patch.object(
                harness, "_run_private_group", return_value=0
            ) as group, redirect_stdout(io.StringIO()):
                self.assertEqual(harness.main(args), 0)
            command, env = group.call_args.args
            for flag in ("--prebuilt-test-dir", "--repository-sha256", "--endpoint-sha256"):
                self.assertEqual(command[command.index(flag) + 1], args[args.index(flag) + 1])
            self.assertIn("--offline", command)
            self.assertNotIn("--fixture", command)
            self.assertNotIn("WOBBEGONG_NATIVE_CUSTODY_FIXTURE", env)
        finally:
            temporary.cleanup()

    def test_incomplete_prebuilt_cli_fails_before_allocating_private_state(self) -> None:
        options = [("--prebuilt-test-dir", "/not-used"),
                   ("--repository-sha256", "a" * 64), ("--endpoint-sha256", "b" * 64)]
        for mask in range(1, 7):
            args = [item for bit, pair in enumerate(options) if mask & (1 << bit) for item in pair]
            with self.subTest(mask=mask), mock.patch.object(harness.tempfile, "TemporaryDirectory") as temporary, mock.patch.object(
                harness, "_run_private_group"
            ) as group, redirect_stdout(io.StringIO()):
                self.assertEqual(harness.main(args), 1)
                temporary.assert_not_called()
                group.assert_not_called()

    def test_default_runner_does_not_forward_prebuilt_inputs(self) -> None:
        self.assertEqual(harness._test_commands(True, None, None, None), harness._cargo_commands(True))
        with mock.patch.object(harness, "_which", return_value="tool"), mock.patch.object(
            harness, "_run_private_group", return_value=0
        ) as group, redirect_stdout(io.StringIO()):
            self.assertEqual(harness.main(["--offline"]), 0)
        command, _ = group.call_args.args
        self.assertNotIn("--prebuilt-test-dir", command)

    def test_private_environment_does_not_rewrite_home(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            env = harness._private_env(root, root)
        self.assertEqual(env.get("HOME"), os.environ.get("HOME"))
        self.assertNotEqual(env["XDG_DATA_HOME"], os.environ.get("HOME"))
        self.assertNotIn("GNOME_KEYRING_CONTROL", env)
        self.assertNotIn("SSH_AUTH_SOCK", env)
        self.assertEqual(env["WOBBEGONG_RUN_NATIVE_CUSTODY_TEST"], "1")
        env["WOBBEGONG_RUN_UNEXPECTED"] = "1"
        env["WOBBEGONG_NATIVE_CRASH_WORKER"] = "1"
        env["WOBBEGONG_NATIVE_CRASH_CUT"] = "root-pending"
        env["WOBBEGONG_NATIVE_CRASH_INDEX"] = "0"
        env["WOBBEGONG_NATIVE_CRASH_INCOMING_WORKER"] = "1"
        env["WOBBEGONG_NATIVE_CRASH_INCOMING_INDEX"] = "23"
        env["WOBBEGONG_NATIVE_CRASH_INCOMING_UNEXPECTED"] = "not-authority"
        env["WOBBEGONG_NATIVE_CRASH_ACK_WORKER"] = "1"
        env["WOBBEGONG_NATIVE_CRASH_ACK_INDEX"] = "15"
        env["WOBBEGONG_NATIVE_CRASH_ACK_UNEXPECTED"] = "not-authority"
        env["WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_WORKER"] = "1"
        env["WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_INDEX"] = "15"
        env["WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_UNEXPECTED"] = "not-authority"
        env["DBUS_STARTER_ADDRESS"] = "ambient"
        env["WOBBEGONG_RUN_NATIVE_FILESYSTEM_TEST"] = "1"
        env["WOBBEGONG_NATIVE_FILESYSTEM_ROOT"] = "/never-fill-this"
        with mock.patch.dict(os.environ, env, clear=True):
            clean = harness._private_env(root, root)
        self.assertNotIn("WOBBEGONG_RUN_UNEXPECTED", clean)
        self.assertFalse(any(key.startswith("WOBBEGONG_NATIVE_CRASH_") for key in clean))
        self.assertNotIn("DBUS_STARTER_ADDRESS", clean)
        self.assertNotIn("WOBBEGONG_RUN_NATIVE_FILESYSTEM_TEST", clean)
        self.assertNotIn("WOBBEGONG_NATIVE_FILESYSTEM_ROOT", clean)

    def test_private_context_accepts_exact_layout_and_rejects_mode_or_symlink(self) -> None:
        temporary, root, marker, env = self.valid_context()
        bus_metadata = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=os.getuid())
        original_lstat = Path.lstat
        original_stat = Path.stat
        def lstat(path, *args, **kwargs):
            return bus_metadata if path == root / "bus" else original_lstat(path, *args, **kwargs)
        def pstat(path, *args, **kwargs):
            return bus_metadata if path == root / "bus" else original_stat(path, *args, **kwargs)
        try:
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(Path, "lstat", lstat), mock.patch.object(Path, "stat", pstat):
                with mock.patch.dict(os.environ, {"DBUS_SESSION_BUS_ADDRESS": f"unix:path={root / 'bus'}"}):
                    self.assertTrue(harness._validate_child_paths(root, root / "tests", root / "runtime", marker))
                (root / "data").chmod(0o755)
                self.assertFalse(harness._validate_child_paths(root, root / "tests", root / "runtime", marker))
                (root / "data").chmod(0o700)
                (root / "config").rmdir()
                (root / "config").symlink_to(root / "data", target_is_directory=True)
                self.assertFalse(harness._validate_child_paths(root, root / "tests", root / "runtime", marker))
        finally:
            temporary.cleanup()

    def test_missing_tools_fails_before_dbus(self) -> None:
        with mock.patch.object(harness, "_which", return_value=None), mock.patch.object(
            harness.subprocess, "run"
        ) as run:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(harness.main([]), 1)
            run.assert_not_called()

    def test_invalid_child_context_fails_before_daemon(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            for name in ("runtime", "tests"):
                (root / name).mkdir()
            marker = root / "marker"
            marker.write_text("wrong\n", encoding="ascii")
            with mock.patch.object(harness, "_which", return_value="tool"), mock.patch.object(
                harness.subprocess, "Popen"
            ) as popen:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(harness._child(root, root / "tests", root / "runtime", marker, True), 1)
                popen.assert_not_called()

    def test_native_missing_tool_fails_before_daemon(self) -> None:
        temporary, root, marker, env = self.valid_context()
        try:
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(harness, "_which", return_value=None), mock.patch.object(harness.subprocess, "Popen") as popen:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(harness._child(root, root / "tests", root / "runtime", marker, True), 1)
                popen.assert_not_called()
        finally:
            temporary.cleanup()

    def test_fixture_is_explicit_and_separate_from_native_environment(self) -> None:
        temporary, root, marker, _ = self.valid_context()
        try:
            native = harness._private_env(root, root / "tests")
            fixture = harness._private_env(root, root / "tests", True)
            self.assertNotIn("WOBBEGONG_NATIVE_CUSTODY_FIXTURE", native)
            self.assertEqual(fixture["WOBBEGONG_NATIVE_CUSTODY_FIXTURE"], "1")
        finally:
            temporary.cleanup()

    def test_timeout_is_bounded(self) -> None:
        self.assertGreater(TIMEOUT := harness.TIMEOUT, 0)
        self.assertGreater(harness.READY_TIMEOUT, 0)
        self.assertLessEqual(TIMEOUT, 35 * 60)

    def test_filesystem_mode_conflicts_and_namespace_arguments_fail_before_allocation(self) -> None:
        for arguments in (
            ["--filesystem-exhaustion", "--service-replacement"],
            ["--namespace-user-fd", "11", "--namespace-mount-fd", "12"],
            ["--internal-filesystem", "--internal-child"],
            ["--internal-filesystem"],
        ):
            with self.subTest(arguments=arguments), \
                 mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                 mock.patch.object(harness.subprocess, "Popen") as popen, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(harness.main(arguments), 1)
            allocate.assert_not_called()
            popen.assert_not_called()
            self.assertNotIn("_OK", output.getvalue())

    def test_missing_namespace_tools_refuse_before_private_allocation(self) -> None:
        for missing in ("unshare", "mount", "umount"):
            with self.subTest(missing=missing), \
                 mock.patch.object(harness, "_which", side_effect=lambda name: None if name == missing else name), \
                 mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                 mock.patch.object(harness.subprocess, "Popen") as popen, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(harness.main(["--filesystem-exhaustion", "--fixture"]), 1)
            allocate.assert_not_called()
            popen.assert_not_called()
            self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_REQUIRED_TOOL_MISSING\n")

    def test_filesystem_worker_is_owned_bounded_and_reaped_after_success_or_timeout(self) -> None:
        for timed_out in (False, True):
            with self.subTest(timed_out=timed_out), tempfile.TemporaryDirectory() as value:
                root = Path(value)
                runtime, test_root = root / "runtime", root / "tests"
                runtime.mkdir(mode=0o700)
                test_root.mkdir(mode=0o700)
                daemon, repository, endpoint, worker = [mock.Mock() for _ in range(4)]
                daemon.poll.return_value = 0
                repository.wait.return_value = endpoint.wait.return_value = 0
                worker.poll.return_value = None if timed_out else 0
                worker.wait.side_effect = [harness.subprocess.TimeoutExpired("owned-worker", 330), 0] if timed_out else [0]
                with mock.patch.object(harness, "_validate_child_paths", return_value=True), \
                     mock.patch.object(harness, "_wait_for_secret_service", return_value=True), \
                     mock.patch.object(harness, "_which", side_effect=lambda name: name), \
                     mock.patch.object(harness, "_test_commands", return_value=[["repository"], ["endpoint"]]), \
                     mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, repository, endpoint, worker]) as popen, \
                     mock.patch.dict(os.environ, {"WOBBEGONG_RUN_NATIVE_FILESYSTEM_TEST": "1",
                                                   "WOBBEGONG_NATIVE_FILESYSTEM_ROOT": "never-forward"}), \
                     redirect_stdout(io.StringIO()) as output:
                    result = harness._child(root, test_root, runtime, root / "marker", True,
                                            fixture=True, filesystem_exhaustion=True)
                self.assertEqual(result, 1 if timed_out else 0)
                calls = popen.call_args_list
                for call in calls[1:3]:
                    self.assertNotIn("WOBBEGONG_RUN_NATIVE_FILESYSTEM_TEST", call.kwargs["env"])
                    self.assertNotIn("WOBBEGONG_NATIVE_FILESYSTEM_ROOT", call.kwargs["env"])
                command = calls[3].args[0]
                self.assertEqual(command[:8], ["unshare", "--user", "--map-current-user", "--keep-caps",
                                               "--mount", "--propagation", "private", "--"])
                self.assertFalse(calls[3].kwargs.get("start_new_session", False))
                descriptors = calls[3].kwargs["pass_fds"]
                self.assertEqual(len(set(descriptors)), 2)
                self.assertEqual(command[command.index("--namespace-user-fd") + 1], str(descriptors[0]))
                self.assertEqual(command[command.index("--namespace-mount-fd") + 1], str(descriptors[1]))
                # Real read-only namespace references were closed by the owner.
                for descriptor in descriptors:
                    with self.assertRaises(OSError):
                        os.fstat(descriptor)
                if timed_out:
                    worker.kill.assert_called_once_with()
                    self.assertEqual(worker.wait.call_args_list, [mock.call(timeout=330), mock.call(timeout=5)])
                    self.assertEqual(output.getvalue().count("FIXTURE_CUSTODY_STAGE_OK"), 2)
                    self.assertIn("NATIVE_CUSTODY_FILESYSTEM_STAGE_TIMEOUT", output.getvalue())
                else:
                    worker.kill.assert_not_called()
                    worker.wait.assert_called_once_with(timeout=330)
                    self.assertEqual(output.getvalue().count("FIXTURE_CUSTODY_STAGE_OK"), 3)

    def test_exit_observation_does_not_reap_leader(self) -> None:
        with mock.patch.object(harness.os, "waitid", return_value=object()) as waitid:
            harness._wait_unreaped(43210, 1)
        waitid.assert_called_once_with(
            harness.os.P_PID, 43210,
            harness.os.WEXITED | harness.os.WNOHANG | harness.os.WNOWAIT,
        )

    def test_exit_observation_timeout_does_not_reap_leader(self) -> None:
        with mock.patch.object(harness.os, "waitid", return_value=None), mock.patch.object(
            harness.time, "monotonic", side_effect=[0, 2]
        ):
            with self.assertRaises(harness.subprocess.TimeoutExpired):
                harness._wait_unreaped(43210, 1)

    def assert_group_cleanup(self, timeout: bool) -> None:
        events = []
        process = mock.Mock(pid=43210)
        process.wait.side_effect = lambda **kwargs: events.append("reap") or 0
        def observe(pid, limit):
            events.append("observe-unreaped")
            if timeout:
                raise harness.subprocess.TimeoutExpired("test", limit)
        with mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_DFL), mock.patch.object(
            harness.subprocess, "Popen", return_value=process
        ) as popen, mock.patch.object(harness, "_wait_unreaped", side_effect=observe), mock.patch.object(
            harness.os, "killpg", side_effect=lambda *args: events.append("kill-group")
        ) as killpg, redirect_stdout(io.StringIO()):
            result = harness._run_private_group(["fixed-test-command"], {})
        self.assertEqual(result, 1 if timeout else 0)
        self.assertEqual(events, ["observe-unreaped", "kill-group", "reap"])
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        killpg.assert_called_once_with(43210, harness.signal.SIGKILL)
        process.wait.assert_called_once_with(timeout=5)

    def test_success_kills_private_group_before_reaping(self) -> None:
        self.assert_group_cleanup(False)

    def test_timeout_kills_private_group_before_reaping(self) -> None:
        self.assert_group_cleanup(True)

    def test_auto_reaping_policy_refuses_before_spawning(self) -> None:
        with mock.patch.object(harness.signal, "getsignal", return_value=harness.signal.SIG_IGN), mock.patch.object(
            harness.subprocess, "Popen"
        ) as popen, redirect_stdout(io.StringIO()):
            self.assertEqual(harness._run_private_group(["fixed-test-command"], {}), 1)
        popen.assert_not_called()

    def test_owned_process_group_success_without_a_service_or_socket(self) -> None:
        self.assertEqual(harness._run_private_group(
            [harness.sys.executable, "-c", "raise SystemExit(0)"], os.environ.copy()
        ), 0)

    def test_owned_process_group_timeout_without_a_service_or_socket(self) -> None:
        with mock.patch.object(harness, "TIMEOUT", 0.05), redirect_stdout(io.StringIO()):
            self.assertEqual(harness._run_private_group(
                [harness.sys.executable, "-c", "import time; time.sleep(30)"], os.environ.copy()
            ), 1)

    def test_bus_configuration_has_no_ambient_activation_and_requires_external_auth(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            config = harness._write_bus_config(root)
            parsed = ET.parse(config).getroot()
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
            self.assertEqual([node.tag for node in parsed], ["type", "auth", "listen", "policy"])
            self.assertEqual(parsed.findtext("type"), "session")
            self.assertEqual(parsed.findtext("auth"), "EXTERNAL")
            self.assertEqual(parsed.findtext("listen"), f"unix:path={root / 'bus'}")
            policy = parsed.find("policy")
            self.assertEqual(policy.attrib, {"user": harness.pwd.getpwuid(os.getuid()).pw_name})
            self.assertEqual([node.attrib for node in policy], [
                {"own": "*"}, {"send_destination": "*"}, {"receive_sender": "*"},
            ])

    # These tests exercise the runner, not native recovery or custody. The ELF
    # fixtures are bounded inert bytes and every service/test launch is mocked.
    recovery_filter = "integration_evidence::first_device::native_custody::recovery_tests"
    original_recovery_markers = (
        ("native-recovery-roundtrip.ready", b"native-recovery-roundtrip-v1\n"),
        ("native-recovery-refusals.ready", b"native-recovery-refusals-v1\n"),
    )
    interruption_recovery_markers = (
        ("native-recovery-interruptions.ready", b"native-recovery-interruptions-v1:9\n"),
        ("native-recovery-publication.ready", b"native-recovery-publication-v1:2\n"),
    )
    recovered_unlock_markers = (
        ("native-recovered-unlock.ready", b"native-recovered-unlock-v1\n"),
    )
    recovered_lifecycle_markers = (
        ("native-recovered-interruptions.ready", b"native-recovered-interruptions-v1:5\n"),
        ("native-recovered-lifecycle.ready", b"native-recovered-lifecycle-v1:9\n"),
        ("native-recovered-publication.ready", b"native-recovered-publication-v1:4\n"),
    )
    owned_dm_markers = (
        ("native-owned-dm-roundtrip.ready", b"native-owned-dm-roundtrip-v1:2\n"),
        ("native-owned-dm-cancellation.ready", b"native-owned-dm-cancellation-v1:8\n"),
        ("native-owned-dm-publication.ready", b"native-owned-dm-publication-v1:2\n"),
    )
    owned_contact_markers = (
        ("native-owned-contact-roundtrip.ready", b"native-owned-contact-roundtrip-v1:2\n"),
        ("native-owned-contact-cancellation.ready", b"native-owned-contact-cancellation-v1:12\n"),
        ("native-owned-contact-publication.ready", b"native-owned-contact-publication-v1:4\n"),
    )
    owned_prekey_markers = (
        ("native-owned-prekey-roundtrip.ready", b"native-owned-prekey-roundtrip-v1:2\n"),
        ("native-owned-prekey-cancellation.ready", b"native-owned-prekey-cancellation-v1:12\n"),
        ("native-owned-prekey-publication.ready", b"native-owned-prekey-publication-v1:4\n"),
    )
    owned_incoming_markers = (
        ("native-owned-incoming-roundtrip.ready", b"native-owned-incoming-roundtrip-v1:2\n"),
        ("native-owned-incoming-cancellation.ready", b"native-owned-incoming-cancellation-v1:24\n"),
        ("native-owned-incoming-publication.ready", b"native-owned-incoming-publication-v1:4\n"),
    )
    owned_incoming_crash_markers = (
        ("native-owned-incoming-crashes.ready", b"native-owned-incoming-crashes-v1:24\n"),
    )
    owned_incoming_ack_markers = (
        ("native-owned-incoming-ack-roundtrip.ready", b"native-owned-incoming-ack-roundtrip-v1:2\n"),
        ("native-owned-incoming-ack-cancellation.ready", b"native-owned-incoming-ack-cancellation-v1:16\n"),
        ("native-owned-incoming-ack-publication.ready", b"native-owned-incoming-ack-publication-v1:4\n"),
    )
    owned_incoming_ack_crash_markers = (
        ("native-owned-incoming-ack-crashes.ready", b"native-owned-incoming-ack-crashes-v1:16\n"),
    )
    owned_received_ack_markers = (
        ("native-owned-received-ack-roundtrip.ready", b"native-owned-received-ack-roundtrip-v1:2\n"),
        ("native-owned-received-ack-cancellation.ready", b"native-owned-received-ack-cancellation-v1:16\n"),
        ("native-owned-received-ack-publication.ready", b"native-owned-received-ack-publication-v1:4\n"),
    )
    owned_received_ack_crash_markers = (
        ("native-owned-received-ack-crashes.ready", b"native-owned-received-ack-crashes-v1:16\n"),
    )
    carrier_dispatch_markers = (
        ("native-carrier-dispatch-roundtrip.ready", b"native-carrier-dispatch-roundtrip-v1:2\n"),
        ("native-carrier-dispatch-dm.ready", b"native-carrier-dispatch-dm-v1:2\n"),
        ("native-carrier-dispatch-controls.ready", b"native-carrier-dispatch-controls-v1:8\n"),
        ("native-carrier-dispatch-interruption.ready", b"native-carrier-dispatch-interruption-v1:8\n"),
    )
    original_recovery_fixture_markers = (
        ("native-recovery-custody-refusals.ready", b"native-recovery-custody-refusals-v1\n"),
    )
    message_page_markers = (
        ("native-message-pages.ready", b"native-message-pages-v1:2\n"),
        ("native-message-page-cancellation.ready", b"native-message-page-cancellation-v1:4\n"),
        ("native-message-page-publication.ready", b"native-message-page-publication-v1:2\n"),
    )
    client_conversation_markers = (
        ("native-client-conversation.ready", b"native-client-conversation-v1:2\n"),
        ("native-client-conversation-cancellation.ready", b"native-client-conversation-cancellation-v1:4\n"),
        ("native-client-conversation-publication.ready", b"native-client-conversation-publication-v1:2\n"),
    )
    client_catalogue_markers = (
        ("native-client-catalogue.ready", b"native-client-catalogue-v1:2\n"),
    )
    recovered_unlock_fixture_markers = (
        ("native-recovered-custody-refusals.ready", b"native-recovered-custody-refusals-v1:3\n"),
    )
    recovered_lifecycle_fixture_markers = (
        ("native-recovered-controller-custody.ready", b"native-recovered-controller-custody-v1:3\n"),
    )
    recovery_markers = (original_recovery_markers + interruption_recovery_markers
                        + recovered_unlock_markers + recovered_lifecycle_markers
                        + owned_dm_markers + owned_contact_markers + owned_prekey_markers
                        + owned_incoming_markers + owned_incoming_crash_markers
                        + owned_incoming_ack_markers + owned_incoming_ack_crash_markers
                        + owned_received_ack_markers + owned_received_ack_crash_markers
                        + carrier_dispatch_markers + message_page_markers + client_conversation_markers
                        + client_catalogue_markers)
    recovery_fixture_markers = (original_recovery_fixture_markers
                                + recovered_unlock_fixture_markers
                                + recovered_lifecycle_fixture_markers)
    recovery_diagnostic_ids = {
        "native-recovery-roundtrip.ready": 0,
        "native-recovery-refusals.ready": 1,
        "native-recovery-interruptions.ready": 2,
        "native-recovery-publication.ready": 3,
        "native-recovered-unlock.ready": 4,
        "native-recovered-interruptions.ready": 5,
        "native-recovered-lifecycle.ready": 6,
        "native-recovered-publication.ready": 7,
        "native-owned-dm-roundtrip.ready": 8,
        "native-owned-dm-cancellation.ready": 9,
        "native-owned-dm-publication.ready": 10,
        "native-owned-contact-roundtrip.ready": 11,
        "native-owned-contact-cancellation.ready": 12,
        "native-owned-contact-publication.ready": 13,
        "native-owned-prekey-roundtrip.ready": 14,
        "native-owned-prekey-cancellation.ready": 15,
        "native-owned-prekey-publication.ready": 16,
        "native-owned-incoming-roundtrip.ready": 17,
        "native-owned-incoming-cancellation.ready": 18,
        "native-owned-incoming-publication.ready": 19,
        "native-owned-incoming-crashes.ready": 20,
        "native-owned-incoming-ack-roundtrip.ready": 21,
        "native-owned-incoming-ack-cancellation.ready": 22,
        "native-owned-incoming-ack-publication.ready": 23,
        "native-owned-incoming-ack-crashes.ready": 24,
        "native-owned-received-ack-roundtrip.ready": 25,
        "native-owned-received-ack-cancellation.ready": 26,
        "native-owned-received-ack-publication.ready": 27,
        "native-recovery-custody-refusals.ready": 28,
        "native-recovered-custody-refusals.ready": 29,
        "native-recovered-controller-custody.ready": 30,
        "native-owned-received-ack-crashes.ready": 31,
        "native-carrier-dispatch-roundtrip.ready": 32,
        "native-carrier-dispatch-dm.ready": 33,
        "native-carrier-dispatch-controls.ready": 34,
        "native-carrier-dispatch-interruption.ready": 35,
        "native-message-pages.ready": 36,
        "native-message-page-cancellation.ready": 37,
        "native-message-page-publication.ready": 38,
        "native-client-conversation.ready": 39,
        "native-client-conversation-cancellation.ready": 40,
        "native-client-conversation-publication.ready": 41,
        "native-client-catalogue.ready": 42,
    }
    fixture_capacity_markers = (
        ("ITEMS", "fixture-capacity-items.ready", b"fixture-capacity-items-v1\n"),
        ("SESSIONS", "fixture-capacity-sessions.ready", b"fixture-capacity-sessions-v1\n"),
        ("PENDING", "fixture-capacity-pending.ready", b"fixture-capacity-pending-v1\n"),
    )

    def required_recovery_markers(self, *, fixture):
        return self.recovery_markers + (self.recovery_fixture_markers if fixture else ())

    def recovery_prebuilt_fixture(self):
        temporary, directory, payloads = self.prebuilt_fixture()
        path = directory / "endpoint-recovery-tests"
        path.write_bytes(b"\x7fELFfixture-recovery")
        path.chmod(0o700)
        payloads[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        return temporary, directory, payloads

    def recovery_digests(self, payloads):
        return tuple(payloads[name] for name in (
            "repository-custody-tests", "endpoint-custody-tests", "endpoint-recovery-tests"
        ))

    def write_recovery_markers(self, test_root, *, fixture):
        for name, payload in self.required_recovery_markers(fixture=fixture):
            path = test_root / name
            path.write_bytes(payload)
            path.chmod(0o600)

    def write_fixture_capacity_markers(self, test_root):
        for _, name, payload in self.fixture_capacity_markers:
            path = test_root / name
            path.write_bytes(payload)
            path.chmod(0o600)

    def run_mocked_recovery_child(self, *, fixture=True, enabled=True,
                                  before=None, stage_effect=None, stage_spawn_error=False,
                                  spawn_error_stage=None, service_ready=True,
                                  boundary_error=None, boundary_replaced=True):
        temporary, root, marker = self.context()
        try:
            test_root = root / "tests"
            if before is not None:
                before(test_root)
            env = harness._private_env(root, test_root, fixture)
            # Even direct child invocation must not forward an ambient opt-in
            # into either baseline test process or an unselected recovery stage.
            env["WOBBEGONG_RUN_NATIVE_RECOVERY_TEST"] = "ambient-not-authority"
            env["WOBBEGONG_NATIVE_CRASH_INCOMING_WORKER"] = "1"
            env["WOBBEGONG_NATIVE_CRASH_INCOMING_INDEX"] = "23"
            env["WOBBEGONG_NATIVE_CRASH_INCOMING_UNEXPECTED"] = "not-authority"
            env["WOBBEGONG_NATIVE_CRASH_ACK_WORKER"] = "1"
            env["WOBBEGONG_NATIVE_CRASH_ACK_INDEX"] = "15"
            env["WOBBEGONG_NATIVE_CRASH_ACK_UNEXPECTED"] = "not-authority"
            env["WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_WORKER"] = "1"
            env["WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_INDEX"] = "15"
            env["WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_UNEXPECTED"] = "not-authority"
            daemon = mock.Mock()
            daemon.poll.return_value = None
            daemon.wait.return_value = 0
            recovery_daemon = mock.Mock()
            recovery_daemon.poll.return_value = None
            recovery_daemon.wait.return_value = 0
            events = []
            owned_service = [daemon]

            def stop_owned_service():
                process = owned_service[0]
                events.append(("stop", "baseline" if process is daemon else "recovery"))
                process.terminate()
                process.wait(timeout=5)

            def reset_boundary():
                events.append(("boundary", "reset"))
                if boundary_error is not None and not boundary_replaced:
                    raise boundary_error
                stop_owned_service()
                owned_service[0] = recovery_daemon
                if boundary_error is not None:
                    raise boundary_error

            def close_boundary():
                events.append(("boundary", "close"))
                stop_owned_service()

            # This fake models only the runner's ownership handoff. Dedicated
            # boundary tests exercise actual owner/PID/readiness validation.
            boundary = SimpleNamespace(reset=mock.Mock(side_effect=reset_boundary),
                                       close=mock.Mock(side_effect=close_boundary))

            def construct_boundary(process, gdbus, boundary_root):
                self.assertIs(process, daemon)
                self.assertEqual((gdbus, boundary_root), ("gdbus", root))
                events.append(("boundary", "create"))
                return boundary

            def readiness(gdbus):
                self.assertEqual(gdbus, "gdbus")
                events.append(("ready", service_ready))
                return service_ready

            stages = [mock.Mock() for _ in range(3 if enabled else 2)]
            for index, process in enumerate(stages, 1):
                def wait(*, timeout, stage_index=index):
                    self.assertEqual(timeout, harness.TIMEOUT)
                    events.append(("wait", stage_index))
                    if stage_effect is not None:
                        code = stage_effect(test_root, stage_index)
                    elif enabled and stage_index == 3:
                        self.write_recovery_markers(test_root, fixture=fixture)
                        code = 0
                    else:
                        code = 0
                    events.append(("exit", stage_index, code))
                    return code
                process.wait.side_effect = wait
            process_results = [daemon, *stages]
            if stage_spawn_error:
                self.assertTrue(enabled)
                spawn_error_stage = 3
            if spawn_error_stage is not None:
                process_results[spawn_error_stage] = OSError("private-fixture-value\nNATIVE_CUSTODY_RUN_OK")
            spawn_index = 0

            def spawn(*args, **kwargs):
                nonlocal spawn_index
                events.append(("spawn", spawn_index))
                process = process_results[spawn_index]
                spawn_index += 1
                if isinstance(process, BaseException):
                    raise process
                return process

            with mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(harness, "_validate_child_paths", return_value=True), \
                 mock.patch.object(harness, "_wait_for_secret_service", side_effect=readiness), \
                 mock.patch.object(harness, "_which", side_effect=lambda name: name), \
                 mock.patch.object(harness, "_FixtureRecoveryBoundary", side_effect=construct_boundary) as boundary_factory, \
                 mock.patch.object(harness.subprocess, "Popen", side_effect=spawn) as popen, \
                 redirect_stdout(io.StringIO()) as output:
                result = harness._child(root, test_root, root / "runtime", marker, True,
                                        fixture=fixture, endpoint_recovery=enabled)
            return SimpleNamespace(result=result, output=output.getvalue(),
                                   calls=popen.call_args_list, daemon=daemon, stages=stages,
                                   boundary=boundary, boundary_factory=boundary_factory,
                                   recovery_daemon=recovery_daemon, events=events)
        finally:
            temporary.cleanup()

    def test_recovery_cargo_commands_preserve_pair_and_use_fixed_module_filter(self) -> None:
        for offline in (False, True):
            with self.subTest(offline=offline):
                commands = harness._cargo_commands(offline, endpoint_recovery=True)
                self.assertEqual(commands[:2], harness._cargo_commands(offline))
                self.assertEqual(commands[2], [
                    "cargo", "test", "--locked", "-p", "wobbegong-secure-endpoint",
                    "--features", "native-linux-integration-evidence", "--lib",
                    *(["--offline"] if offline else []), "--", "--test-threads=1",
                    self.recovery_filter,
                ])
                self.assertEqual(len(commands), 3)
                self.assertNotIn("--exact", commands[2])
                self.assertEqual(harness._test_commands(
                    offline, None, None, None, endpoint_recovery=True), commands)
        with self.assertRaises(ValueError):
            harness._cargo_commands(True, True, endpoint_recovery=True)

    def test_recovery_prebuilt_commands_preserve_pair_and_select_only_fixed_third_file(self) -> None:
        temporary, directory, payloads = self.recovery_prebuilt_fixture()
        try:
            digests = self.recovery_digests(payloads)
            baseline = harness._prebuilt_commands(directory, digests[:2])
            commands = harness._prebuilt_commands(directory, digests, endpoint_recovery=True)
            self.assertEqual(commands[:2], baseline)
            self.assertEqual(commands[2], [str(directory / "endpoint-recovery-tests"),
                                           "--test-threads=1", self.recovery_filter])
            self.assertEqual(len(commands), 3)
            self.assertNotIn("--exact", commands[2])
            self.assertEqual(harness._test_commands(
                True, directory, *digests[:2], endpoint_recovery=True,
                endpoint_recovery_digest=digests[2]), commands)
            self.assertEqual(harness._test_commands(True, directory, *digests[:2]), baseline)
        finally:
            temporary.cleanup()

    def test_recovery_prebuilt_rejects_wrong_digest_arity_and_conflicting_stage(self) -> None:
        temporary, directory, payloads = self.recovery_prebuilt_fixture()
        try:
            digests = self.recovery_digests(payloads)
            for supplied in ((), digests[:1], digests[:2], (*digests, digests[2])):
                with self.subTest(count=len(supplied)), self.assertRaises(ValueError):
                    harness._prebuilt_commands(directory, supplied, endpoint_recovery=True)
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, digests)
            with self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, digests, True, endpoint_recovery=True)
        finally:
            temporary.cleanup()

    def test_recovery_prebuilt_rejects_malformed_and_mismatching_third_digest(self) -> None:
        temporary, directory, payloads = self.recovery_prebuilt_fixture()
        try:
            digests = self.recovery_digests(payloads)
            for invalid in ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64,
                            digests[2] + "\n", " " + digests[2], "0" * 64, digests[1]):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    harness._prebuilt_commands(directory, (*digests[:2], invalid),
                                               endpoint_recovery=True)
        finally:
            temporary.cleanup()

    def test_recovery_third_artifact_uses_same_owned_bounded_elf_checks(self) -> None:
        for shape in ("missing", "mode", "symlink", "hardlink", "directory", "nonelf", "short", "oversize"):
            with self.subTest(shape=shape):
                temporary, directory, payloads = self.recovery_prebuilt_fixture()
                try:
                    digests = self.recovery_digests(payloads)
                    harness._prebuilt_commands(directory, digests, endpoint_recovery=True)
                    path = directory / "endpoint-recovery-tests"
                    if shape in ("missing", "symlink", "directory"):
                        path.unlink()
                        if shape == "symlink":
                            path.symlink_to(directory / "endpoint-custody-tests")
                        elif shape == "directory":
                            path.mkdir(mode=0o700)
                    elif shape == "mode":
                        path.chmod(0o755)
                    elif shape == "hardlink":
                        (directory / "recovery-alias").hardlink_to(path)
                    elif shape in ("nonelf", "short"):
                        path.write_bytes(b"not-an-elf" if shape == "nonelf" else b"\x7fEL")
                        digests = (*digests[:2], hashlib.sha256(path.read_bytes()).hexdigest())
                    else:
                        with path.open("r+b") as stream:
                            stream.truncate(harness.MAX_PREBUILT_BYTES + 1)
                    with self.assertRaises(ValueError):
                        harness._prebuilt_commands(directory, digests, endpoint_recovery=True)
                finally:
                    temporary.cleanup()

    def test_recovery_test_commands_refuse_missing_unselected_or_cross_profile_digest(self) -> None:
        temporary, directory, payloads = self.recovery_prebuilt_fixture()
        try:
            digests = self.recovery_digests(payloads)
            cases = [
                ((True, directory, *digests[:2]), {"endpoint_recovery": True}),
                ((True, directory, *digests[:2]), {"endpoint_recovery_digest": digests[2]}),
                ((True, None, None, None), {"endpoint_recovery_digest": digests[2]}),
                ((True, None, None, None), {"endpoint_recovery": True, "endpoint_recovery_digest": digests[2]}),
                ((True, directory, *digests[:2], True, digests[2]), {"endpoint_recovery": True}),
                ((True, directory, *digests[:2], False, digests[2]),
                 {"endpoint_recovery": True, "endpoint_recovery_digest": digests[2]}),
            ]
            for index, (args, kwargs) in enumerate(cases):
                with self.subTest(case=index), self.assertRaises(ValueError):
                    harness._test_commands(*args, **kwargs)
            for mask in range(1, 7):
                supplied = [value if mask & (1 << index) else None
                            for index, value in enumerate((directory, *digests[:2]))]
                with self.subTest(partial_mask=mask), self.assertRaises(ValueError):
                    harness._test_commands(True, *supplied, endpoint_recovery=True,
                                           endpoint_recovery_digest=digests[2])
        finally:
            temporary.cleanup()

    def test_recovery_cli_mode_conflicts_fail_before_tools_allocation_or_dispatch(self) -> None:
        for mode in ("--service-replacement", "--filesystem-exhaustion", "--keyring-exhaustion",
                     "--endpoint-crashes", "--service-crashes", "--internal-filesystem", "--internal-keyring"):
            for fixture in (False, True):
                args = ["--endpoint-recovery", mode, *(["--fixture"] if fixture else [])]
                with self.subTest(mode=mode, fixture=fixture), \
                     mock.patch.object(harness, "_which") as which, \
                     mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                     mock.patch.object(harness.subprocess, "Popen") as popen, \
                     mock.patch.object(harness, "_run_private_group") as group, \
                     mock.patch.object(harness, "_child") as child, \
                     redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(harness.main(args), 1)
                self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_RECOVERY_MODE_CONFLICT\n")
                for uncalled in (which, allocate, popen, group, child):
                    uncalled.assert_not_called()

    def test_recovery_child_mode_conflicts_fail_before_context_or_process_checks(self) -> None:
        for mode in ("service_replacement", "filesystem_exhaustion", "keyring_exhaustion",
                     "endpoint_crashes", "service_crashes"):
            with self.subTest(mode=mode), \
                 mock.patch.object(harness, "_validate_child_paths") as validate, \
                 mock.patch.object(harness.subprocess, "Popen") as popen, \
                 redirect_stdout(io.StringIO()) as output:
                unused = Path("/never-used")
                self.assertEqual(harness._child(unused, unused, unused, unused, True,
                                               endpoint_recovery=True, **{mode: True}), 1)
            self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_RECOVERY_MODE_CONFLICT\n")
            validate.assert_not_called()
            popen.assert_not_called()

    def test_recovery_cli_digest_refusals_do_not_allocate_private_state(self) -> None:
        temporary, directory, payloads = self.recovery_prebuilt_fixture()
        try:
            digests = self.recovery_digests(payloads)
            pair = ["--prebuilt-test-dir", str(directory), "--repository-sha256", digests[0],
                    "--endpoint-sha256", digests[1]]
            cases = [
                ["--endpoint-recovery-sha256", digests[2]],
                ["--endpoint-recovery", "--endpoint-recovery-sha256", digests[2]],
                [*pair, "--endpoint-recovery-sha256", digests[2]],
                [*pair, "--endpoint-recovery"],
                [*pair, "--endpoint-recovery", "--endpoint-phase-sha256", digests[2]],
                *[[*pair, "--endpoint-recovery", "--endpoint-recovery-sha256", invalid]
                  for invalid in ("", "A" * 64, "0" * 64)],
            ]
            for index, args in enumerate(cases):
                with self.subTest(case=index), \
                     mock.patch.object(harness, "_which") as which, \
                     mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                     mock.patch.object(harness, "_run_private_group") as group, \
                     redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(harness.main(args), 1)
                self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_PREBUILT_INPUTS_INVALID\n")
                which.assert_not_called()
                allocate.assert_not_called()
                group.assert_not_called()
        finally:
            temporary.cleanup()

    def test_recovery_cli_forwards_native_and_fixture_prebuilt_inputs_exactly(self) -> None:
        temporary, directory, payloads = self.recovery_prebuilt_fixture()
        try:
            digests = self.recovery_digests(payloads)
            for fixture in (False, True):
                args = ["--offline", "--endpoint-recovery", "--prebuilt-test-dir", str(directory),
                        "--repository-sha256", digests[0], "--endpoint-sha256", digests[1],
                        "--endpoint-recovery-sha256", digests[2], *(["--fixture"] if fixture else [])]
                with self.subTest(fixture=fixture), \
                     mock.patch.dict(os.environ, {"WOBBEGONG_RUN_NATIVE_RECOVERY_TEST": "1"}), \
                     mock.patch.object(harness, "_which", side_effect=lambda name: None if name == "cargo" else name), \
                     mock.patch.object(harness.importlib, "import_module"), \
                     mock.patch.object(harness, "_run_private_group", return_value=0) as group, \
                     redirect_stdout(io.StringIO()):
                    self.assertEqual(harness.main(args), 0)
                command, env = group.call_args.args
                self.assertEqual(command.count("--endpoint-recovery"), 1)
                self.assertIn("--offline", command)
                self.assertEqual("--fixture" in command, fixture)
                self.assertEqual(env.get("WOBBEGONG_NATIVE_CUSTODY_FIXTURE"), "1" if fixture else None)
                self.assertNotIn("WOBBEGONG_RUN_NATIVE_RECOVERY_TEST", env)
                self.assertNotIn("--endpoint-phase-sha256", command)
                for flag in ("--prebuilt-test-dir", "--repository-sha256", "--endpoint-sha256",
                             "--endpoint-recovery-sha256"):
                    self.assertEqual(command.count(flag), 1)
                    self.assertEqual(command[command.index(flag) + 1], args[args.index(flag) + 1])
        finally:
            temporary.cleanup()

    def test_recovery_cli_cargo_forwarding_and_default_are_separate(self) -> None:
        for enabled in (False, True):
            args = ["--offline", *(["--endpoint-recovery"] if enabled else [])]
            with self.subTest(enabled=enabled), \
                 mock.patch.dict(os.environ, {"WOBBEGONG_RUN_NATIVE_RECOVERY_TEST": "1"}), \
                 mock.patch.object(harness, "_which", return_value="tool"), \
                 mock.patch.object(harness, "_run_private_group", return_value=0) as group, \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(harness.main(args), 0)
            command, env = group.call_args.args
            self.assertEqual("--endpoint-recovery" in command, enabled)
            self.assertNotIn("--endpoint-recovery-sha256", command)
            self.assertNotIn("--prebuilt-test-dir", command)
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_RECOVERY_TEST", env)

    def test_recovery_internal_child_forwards_only_fixed_keyword_inputs(self) -> None:
        for prebuilt in (False, True):
            args = ["--internal-child", "--offline", "--fixture", "--endpoint-recovery",
                    "--root", "/unused/root", "--test-root", "/unused/root/tests",
                    "--runtime", "/unused/root/runtime", "--marker", "/unused/root/private-marker"]
            if prebuilt:
                args.extend(["--prebuilt-test-dir", "/unused/prebuilt", "--repository-sha256", "a" * 64,
                             "--endpoint-sha256", "b" * 64, "--endpoint-recovery-sha256", "c" * 64])
            with self.subTest(prebuilt=prebuilt), \
                 mock.patch.object(harness, "_child", return_value=7) as child, \
                 mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                 mock.patch.object(harness.subprocess, "Popen") as popen:
                self.assertEqual(harness.main(args), 7)
            self.assertEqual(child.call_args.kwargs, {
                "endpoint_recovery": True,
                "endpoint_recovery_digest": "c" * 64 if prebuilt else None,
            })
            self.assertEqual(child.call_args.args[:6], (
                Path("/unused/root"), Path("/unused/root/tests"), Path("/unused/root/runtime"),
                Path("/unused/root/private-marker"), True, True,
            ))
            self.assertEqual(child.call_args.args[6:9],
                             (Path("/unused/prebuilt"), "a" * 64, "b" * 64) if prebuilt else (None, None, None))
            allocate.assert_not_called()
            popen.assert_not_called()

    def test_recovery_child_positive_markers_and_optin_are_stage_three_only(self) -> None:
        for fixture in (False, True):
            with self.subTest(fixture=fixture):
                result = self.run_mocked_recovery_child(fixture=fixture)
                label = "FIXTURE_CUSTODY" if fixture else "NATIVE_CUSTODY"
                self.assertEqual(result.result, 0)
                self.assertEqual(result.output, f"{label}_STAGE_OK\n{label}_STAGE_OK\n"
                                 f"{label}_RECOVERY_OK\n{label}_STAGE_OK\n")
                self.assertEqual(len(result.calls), 4)
                commands = harness._cargo_commands(True, endpoint_recovery=True)
                for index, call in enumerate(result.calls[1:], 1):
                    self.assertEqual(call.args[0], commands[index - 1])
                    env = call.kwargs["env"]
                    self.assertEqual(env.get("WOBBEGONG_RUN_NATIVE_RECOVERY_TEST"), "1" if index == 3 else None)
                    self.assertEqual(env["WOBBEGONG_RUN_NATIVE_CUSTODY_TEST"], "1")
                    self.assertEqual(env.get("WOBBEGONG_NATIVE_CUSTODY_FIXTURE"), "1" if fixture else None)
                    self.assertFalse(call.kwargs.get("start_new_session", False))
                    self.assertEqual(call.kwargs["stdout"], harness.subprocess.DEVNULL)
                    self.assertEqual(call.kwargs["stderr"], harness.subprocess.DEVNULL)
                result.daemon.terminate.assert_called_once_with()
                result.daemon.wait.assert_called_once_with(timeout=5)

    def test_recovery_marker_contract_has_exact_forty_native_and_forty_three_fixture_markers(self) -> None:
        self.assertEqual(harness.ENDPOINT_RECOVERY_MARKERS, self.recovery_markers)
        self.assertEqual(harness.ENDPOINT_RECOVERY_FIXTURE_MARKERS, self.recovery_fixture_markers)
        for fixture, expected_count in ((False, 40), (True, 43)):
            with self.subTest(fixture=fixture):
                required = self.required_recovery_markers(fixture=fixture)
                self.assertEqual(len(required), expected_count)
                self.assertEqual(len({name for name, _ in required}), expected_count)

    def test_recovery_dispatch_markers_are_required_beyond_legacy_completion_sets(self) -> None:
        self.assertEqual(
            {name: self.recovery_diagnostic_ids[name] for name, _ in self.carrier_dispatch_markers},
            {
                "native-carrier-dispatch-roundtrip.ready": 32,
                "native-carrier-dispatch-dm.ready": 33,
                "native-carrier-dispatch-controls.ready": 34,
                "native-carrier-dispatch-interruption.ready": 35,
            },
        )
        missing_dispatch_mask = "0000000F00000000"
        for fixture in (False, True):
            def finish(test_root, index):
                if index == 3:
                    for name, payload in self.recovery_markers:
                        if (name, payload) in self.carrier_dispatch_markers:
                            continue
                        (test_root / name).write_bytes(payload)
                        (test_root / name).chmod(0o600)
                    if fixture:
                        for name, payload in self.recovery_fixture_markers:
                            (test_root / name).write_bytes(payload)
                            (test_root / name).chmod(0o600)
                return 0

            with self.subTest(fixture=fixture):
                result = self.run_mocked_recovery_child(fixture=fixture, stage_effect=finish)
                self.assertEqual(result.result, 1)
                self.assertIn(f"MISSING_V1_{missing_dispatch_mask}", result.output)
                prefix = "FIXTURE" if fixture else "NATIVE"
                self.assertNotIn(f"{prefix}_CUSTODY_RECOVERY_OK", result.output)
                self.assertNotIn(f"{prefix}_CUSTODY_RUN_OK", result.output)
                self.assertEqual(result.output.count(f"{prefix}_CUSTODY_STAGE_OK"), 2)

    def test_message_page_markers_are_each_mandatory_without_renumbering_old_groups(self) -> None:
        self.assertEqual([self.recovery_diagnostic_ids[name] for name, _ in self.message_page_markers],
                         [36, 37, 38])
        for missing, _ in self.message_page_markers:
            def finish(test_root, index):
                if index == 3:
                    self.write_recovery_markers(test_root, fixture=True)
                    (test_root / missing).unlink()
                return 0

            with self.subTest(missing=missing):
                result = self.run_mocked_recovery_child(fixture=True, stage_effect=finish)
                self.assertEqual(result.result, 1)
                self.assertNotIn("FIXTURE_CUSTODY_RECOVERY_OK", result.output)
                mask = 1 << self.recovery_diagnostic_ids[missing]
                self.assertIn(f"MISSING_V1_{mask:016X}", result.output)

    def test_conversation_markers_are_mandatory_after_all_legacy_groups(self) -> None:
        self.assertEqual([self.recovery_diagnostic_ids[name] for name, _ in self.client_conversation_markers],
                         [39, 40, 41])
        for fixture in (False, True):
            for missing, _ in self.client_conversation_markers:
                def finish(test_root, index):
                    if index == 3:
                        self.write_recovery_markers(test_root, fixture=fixture)
                        (test_root / missing).unlink()
                    return 0

                with self.subTest(fixture=fixture, missing=missing):
                    result = self.run_mocked_recovery_child(fixture=fixture, stage_effect=finish)
                    self.assertEqual(result.result, 1)
                    bit = 1 << self.recovery_diagnostic_ids[missing]
                    self.assertIn(f"MISSING_V1_{bit:016X}", result.output)
                    self.assertNotIn("_RECOVERY_OK", result.output)
                    self.assertNotIn("_RUN_OK", result.output)

    def test_catalogue_marker_is_required_with_new_stable_bit_after_legacy_groups(self) -> None:
        self.assertEqual(self.client_catalogue_markers,
                         (("native-client-catalogue.ready", b"native-client-catalogue-v1:2\n"),))
        missing, _ = self.client_catalogue_markers[0]
        self.assertEqual(self.recovery_diagnostic_ids[missing], 42)
        for fixture in (False, True):
            def finish(test_root, index):
                if index == 3:
                    self.write_recovery_markers(test_root, fixture=fixture)
                    (test_root / missing).unlink()
                return 0

            with self.subTest(fixture=fixture):
                result = self.run_mocked_recovery_child(fixture=fixture, stage_effect=finish)
                self.assertEqual(result.result, 1)
                self.assertIn(f"MISSING_V1_{1 << 42:016X}", result.output)
                self.assertNotIn("_RECOVERY_OK", result.output)
                self.assertNotIn("_RUN_OK", result.output)

    def test_fixture_boundary_resets_once_only_after_both_baseline_exits(self) -> None:
        result = self.run_mocked_recovery_child()
        self.assertEqual(result.result, 0)
        result.boundary_factory.assert_called_once()
        result.boundary.reset.assert_called_once_with()
        result.boundary.close.assert_called_once_with()
        self.assertEqual(result.events, [
            ("spawn", 0), ("ready", True), ("boundary", "create"),
            ("spawn", 1), ("wait", 1), ("exit", 1, 0),
            ("spawn", 2), ("wait", 2), ("exit", 2, 0),
            ("boundary", "reset"), ("stop", "baseline"),
            ("spawn", 3), ("wait", 3), ("exit", 3, 0),
            ("boundary", "close"), ("stop", "recovery"),
        ])
        for process in (result.daemon, result.recovery_daemon):
            process.terminate.assert_called_once_with()
            process.wait.assert_called_once_with(timeout=5)
        self.assertEqual(result.output, "FIXTURE_CUSTODY_STAGE_OK\n" * 2
                         + "FIXTURE_CUSTODY_RECOVERY_OK\nFIXTURE_CUSTODY_STAGE_OK\n")

    def test_native_and_unselected_modes_never_construct_fixture_boundary(self) -> None:
        for fixture, enabled in ((False, False), (False, True), (True, False)):
            with self.subTest(fixture=fixture, enabled=enabled):
                result = self.run_mocked_recovery_child(fixture=fixture, enabled=enabled)
                self.assertEqual(result.result, 0)
                result.boundary_factory.assert_not_called()
                result.boundary.reset.assert_not_called()
                result.boundary.close.assert_not_called()
                result.recovery_daemon.terminate.assert_not_called()
                result.daemon.terminate.assert_called_once_with()
                result.daemon.wait.assert_called_once_with(timeout=5)
                self.assertFalse(any(event[0] == "boundary" for event in result.events))

    def test_fixture_boundary_is_not_constructed_before_initial_service_readiness(self) -> None:
        result = self.run_mocked_recovery_child(service_ready=False)
        self.assertEqual(result.result, 1)
        self.assertEqual(result.output, "NATIVE_CUSTODY_SECRET_SERVICE_NOT_READY\n")
        self.assertEqual(result.events, [("spawn", 0), ("ready", False)])
        result.boundary_factory.assert_not_called()
        result.boundary.close.assert_not_called()
        result.daemon.terminate.assert_called_once_with()
        result.daemon.wait.assert_called_once_with(timeout=5)
        for stage in result.stages:
            stage.wait.assert_not_called()

    def test_baseline_failure_timeout_or_spawn_refusal_never_resets_fixture(self) -> None:
        for failed_stage in (1, 2):
            for failure in ("nonzero", "timeout", "oserror", "spawn"):
                def finish(root, index):
                    if index != failed_stage:
                        return 0
                    if failure == "timeout":
                        raise harness.subprocess.TimeoutExpired("private-fixture-value", harness.TIMEOUT)
                    if failure == "oserror":
                        raise OSError("private-fixture-value")
                    return 1

                with self.subTest(stage=failed_stage, failure=failure), \
                     mock.patch.object(harness, "_report_recovery_failure_progress") as report:
                    result = self.run_mocked_recovery_child(
                        stage_effect=finish, spawn_error_stage=failed_stage if failure == "spawn" else None)
                    report.assert_not_called()
                self.assertEqual(result.result, 1)
                failure_label = {
                    "nonzero": f"NATIVE_CUSTODY_STAGE_{failed_stage}_TEST_FAILED",
                    "timeout": f"NATIVE_CUSTODY_STAGE_{failed_stage}_TEST_TIMEOUT",
                    "oserror": f"NATIVE_CUSTODY_STAGE_{failed_stage}_FAILED",
                    "spawn": f"NATIVE_CUSTODY_STAGE_{failed_stage}_FAILED",
                }[failure]
                self.assertEqual(result.output, "FIXTURE_CUSTODY_STAGE_OK\n" * (failed_stage - 1)
                                 + failure_label + "\n")
                self.assertEqual(len(result.calls), 1 + failed_stage)
                result.boundary_factory.assert_called_once()
                result.boundary.reset.assert_not_called()
                result.boundary.close.assert_called_once_with()
                self.assertEqual(result.events[-2:], [("boundary", "close"), ("stop", "baseline")])
                result.daemon.terminate.assert_called_once_with()
                result.daemon.wait.assert_called_once_with(timeout=5)
                result.recovery_daemon.terminate.assert_not_called()
                result.stages[2].wait.assert_not_called()

    def test_boundary_refusal_stops_recovery_and_closes_current_owner_without_diagnostics(self) -> None:
        for error_type in (OSError, ValueError, harness.subprocess.TimeoutExpired):
            for replaced in (False, True):
                for capacity_present in (False, True):
                    message = "private-fixture-value\nFIXTURE_CUSTODY_RECOVERY_OK"
                    error = (error_type(message, 1) if error_type is harness.subprocess.TimeoutExpired
                             else error_type(message))

                    def finish(root, index):
                        if index == 2:
                            # Even forged completion left by a baseline cannot
                            # bypass the separate fixture-boundary refusal.
                            self.write_recovery_markers(root, fixture=True)
                            if capacity_present:
                                self.write_fixture_capacity_markers(root)
                        return 0

                    with self.subTest(error=error_type.__name__, replaced=replaced,
                                      capacity=capacity_present), \
                         mock.patch.object(harness, "_report_recovery_failure_progress") as report, \
                         mock.patch.object(harness, "_fixture_capacity_progress") as capacity, \
                         mock.patch.object(harness, "_read_restart_request") as read_marker:
                        result = self.run_mocked_recovery_child(
                            stage_effect=finish, boundary_error=error, boundary_replaced=replaced)
                        report.assert_not_called()
                        capacity.assert_not_called()
                        read_marker.assert_not_called()
                    self.assertEqual(result.result, 1)
                    self.assertEqual(result.output, "FIXTURE_CUSTODY_STAGE_OK\n" * 2
                                     + "FIXTURE_CUSTODY_RECOVERY_BOUNDARY_FAILED\n")
                    self.assertEqual(len(result.calls), 3)
                    result.stages[2].wait.assert_not_called()
                    result.boundary.reset.assert_called_once_with()
                    result.boundary.close.assert_called_once_with()
                    self.assertEqual(result.events[-2:], [
                        ("boundary", "close"), ("stop", "recovery" if replaced else "baseline")])
                    result.daemon.terminate.assert_called_once_with()
                    result.daemon.wait.assert_called_once_with(timeout=5)
                    if replaced:
                        result.recovery_daemon.terminate.assert_called_once_with()
                        result.recovery_daemon.wait.assert_called_once_with(timeout=5)
                    else:
                        result.recovery_daemon.terminate.assert_not_called()
                        result.recovery_daemon.wait.assert_not_called()

    def test_recovery_outcomes_always_close_replacement_not_only_old_service(self) -> None:
        for outcome in ("success", "missing", "nonzero", "timeout", "oserror", "spawn"):
            def finish(root, index):
                if index == 3:
                    if outcome == "timeout":
                        raise harness.subprocess.TimeoutExpired("fixed-fixture", harness.TIMEOUT)
                    if outcome == "oserror":
                        raise OSError("fixed-fixture")
                    if outcome != "missing":
                        self.write_recovery_markers(root, fixture=True)
                    return 1 if outcome == "nonzero" else 0
                return 0

            with self.subTest(outcome=outcome):
                result = self.run_mocked_recovery_child(
                    stage_effect=finish, stage_spawn_error=outcome == "spawn")
                self.assertEqual(result.result, 0 if outcome == "success" else 1)
                result.boundary.reset.assert_called_once_with()
                result.boundary.close.assert_called_once_with()
                self.assertEqual(result.events[-2:], [("boundary", "close"), ("stop", "recovery")])
                for process in (result.daemon, result.recovery_daemon):
                    process.terminate.assert_called_once_with()
                    process.wait.assert_called_once_with(timeout=5)

    def test_absent_capacity_observations_do_not_satisfy_recovery_completion(self) -> None:
        for outcome in ("success", "missing", "nonzero"):
            def finish(root, index):
                if index == 3:
                    for _, name, _ in self.fixture_capacity_markers:
                        self.assertFalse(os.path.lexists(root / name))
                    if outcome != "missing":
                        self.write_recovery_markers(root, fixture=True)
                    return 1 if outcome == "nonzero" else 0
                return 0

            with self.subTest(outcome=outcome):
                result = self.run_mocked_recovery_child(stage_effect=finish)
                self.assertEqual(result.result, 0 if outcome == "success" else 1)
                self.assertEqual("FIXTURE_CUSTODY_RECOVERY_OK\n" in result.output, outcome == "success")
                if outcome == "success":
                    self.assertNotIn("CUSTODY_CAPACITY", result.output)
                else:
                    for kind, _, _ in self.fixture_capacity_markers:
                        self.assertIn(f"FIXTURE_CUSTODY_CAPACITY_{kind}_V1_UNOBSERVED\n", result.output)
                    expected = ("NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID" if outcome == "missing"
                                else "NATIVE_CUSTODY_STAGE_3_TEST_FAILED")
                    self.assertTrue(result.output.endswith(expected + "\n"))

    def test_recovery_default_child_scrubs_ambient_optin_without_extra_stage_or_markers(self) -> None:
        for fixture in (False, True):
            with self.subTest(fixture=fixture):
                result = self.run_mocked_recovery_child(fixture=fixture, enabled=False)
                label = "FIXTURE_CUSTODY" if fixture else "NATIVE_CUSTODY"
                self.assertEqual(result.result, 0)
                self.assertEqual(result.output, f"{label}_STAGE_OK\n" * 2)
                self.assertEqual(len(result.calls), 3)
                self.assertEqual([call.args[0] for call in result.calls[1:]], harness._cargo_commands(True))
                for call in result.calls[1:]:
                    self.assertNotIn("WOBBEGONG_RUN_NATIVE_RECOVERY_TEST", call.kwargs["env"])

    def test_incoming_and_both_ack_worker_controls_are_scrubbed_from_every_default_and_recovery_stage(self) -> None:
        for fixture in (False, True):
            for enabled in (False, True):
                with self.subTest(fixture=fixture, enabled=enabled):
                    result = self.run_mocked_recovery_child(fixture=fixture, enabled=enabled)
                    self.assertEqual(result.result, 0)
                    self.assertEqual(len(result.calls[1:]), 3 if enabled else 2)
                    # These values were deliberately injected after _private_env:
                    # direct child dispatch must independently remove them.
                    source_env = result.calls[0].kwargs["env"]
                    for prefix, index in (("WOBBEGONG_NATIVE_CRASH_INCOMING_", "23"),
                                          ("WOBBEGONG_NATIVE_CRASH_ACK_", "15"),
                                          ("WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_", "15")):
                        self.assertEqual(source_env[prefix + "WORKER"], "1")
                        self.assertEqual(source_env[prefix + "INDEX"], index)
                        self.assertEqual(source_env[prefix + "UNEXPECTED"], "not-authority")
                        for call in result.calls[1:]:
                            self.assertFalse(any(name.startswith(prefix) for name in call.kwargs["env"]))

    def test_recovery_preexisting_completion_refuses_before_daemon_even_for_dangling_symlink(self) -> None:
        for fixture in (False, True):
            for name, payload in self.required_recovery_markers(fixture=fixture):
                for shape in ("valid", "wrong", "dangling-symlink", "symlink", "hardlink", "directory"):
                    def create(test_root):
                        path = test_root / name
                        if shape == "dangling-symlink":
                            path.symlink_to(test_root / "missing")
                        elif shape == "symlink":
                            target = test_root / "marker-target"
                            target.write_bytes(payload)
                            target.chmod(0o600)
                            path.symlink_to(target)
                        elif shape == "directory":
                            path.mkdir(mode=0o700)
                        else:
                            path.write_bytes(payload if shape in ("valid", "hardlink") else b"wrong\n")
                            path.chmod(0o600)
                            if shape == "hardlink":
                                (test_root / "marker-alias").hardlink_to(path)
                    with self.subTest(fixture=fixture, name=name, shape=shape):
                        result = self.run_mocked_recovery_child(fixture=fixture, before=create)
                        self.assertEqual(result.result, 1)
                        self.assertEqual(result.output, "NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID\n")
                        self.assertEqual(result.calls, [])

    def test_recovery_exit_zero_without_markers_is_not_execution_evidence(self) -> None:
        for fixture in (False, True):
            with self.subTest(fixture=fixture):
                result = self.run_mocked_recovery_child(fixture=fixture, stage_effect=lambda root, index: 0)
                self.assertEqual(result.result, 1)
                self.assertIn("NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID\n", result.output)
                self.assertNotIn("_RECOVERY_OK", result.output)
                self.assertEqual(result.output.count("_STAGE_OK"), 2)
                self.assertEqual(len(result.calls), 4)
                result.daemon.terminate.assert_called_once_with()

    def test_recovery_each_required_marker_must_be_present_and_exact_after_success(self) -> None:
        for fixture in (False, True):
            for name, payload in self.required_recovery_markers(fixture=fixture):
                for shape in ("missing", "empty", "wrong", "same-size", "wrong-count",
                              "truncated", "trailing", "duplicate", "mode", "symlink",
                              "hardlink", "directory"):
                    def finish(test_root, index):
                        if index == 3:
                            self.write_recovery_markers(test_root, fixture=fixture)
                            path = test_root / name
                            if shape in ("missing", "symlink", "directory"):
                                path.unlink()
                                if shape == "symlink":
                                    target = test_root / "marker-target"
                                    target.write_bytes(payload)
                                    target.chmod(0o600)
                                    path.symlink_to(target)
                                elif shape == "directory":
                                    path.mkdir(mode=0o700)
                            elif shape == "wrong":
                                path.write_bytes(b"wrong\n")
                            elif shape == "empty":
                                path.write_bytes(b"")
                            elif shape == "same-size":
                                path.write_bytes(b"X" + payload[1:])
                            elif shape == "wrong-count":
                                prefix, separator, count = payload.rstrip(b"\n").rpartition(b":")
                                path.write_bytes(
                                    prefix + b":" + str(int(count) + 1).encode("ascii") + b"\n"
                                    if separator else payload[:-1] + b":1\n"
                                )
                            elif shape == "truncated":
                                path.write_bytes(payload[:-1])
                            elif shape == "trailing":
                                path.write_bytes(path.read_bytes() + b"\n")
                            elif shape == "duplicate":
                                path.write_bytes(payload + payload)
                            elif shape == "mode":
                                path.chmod(0o644)
                            else:
                                (test_root / "marker-alias").hardlink_to(path)
                        return 0
                    with self.subTest(fixture=fixture, name=name, shape=shape):
                        result = self.run_mocked_recovery_child(fixture=fixture, stage_effect=finish)
                        self.assertEqual(result.result, 1)
                        self.assertTrue(result.output.endswith("NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID\n"))
                        self.assertNotIn("_RECOVERY_OK", result.output)
                        self.assertEqual(result.output.count("_STAGE_OK"), 2)
                        result.daemon.terminate.assert_called_once_with()

    def test_recovery_original_and_previous_completion_sets_cannot_satisfy_received_ack_crashes(self) -> None:
        releases = (
            ("original", self.original_recovery_markers,
             self.original_recovery_fixture_markers, 2, 3),
            ("interruptions", self.original_recovery_markers + self.interruption_recovery_markers,
             self.original_recovery_fixture_markers, 4, 5),
            ("recovered-unlock", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers,
             self.original_recovery_fixture_markers + self.recovered_unlock_fixture_markers, 5, 7),
            ("recovered-lifecycle", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers + self.recovered_lifecycle_markers,
             self.recovery_fixture_markers, 8, 11),
            ("owned-dm", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers + self.recovered_lifecycle_markers + self.owned_dm_markers,
             self.recovery_fixture_markers, 11, 14),
            ("owned-contact", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers + self.recovered_lifecycle_markers
             + self.owned_dm_markers + self.owned_contact_markers,
             self.recovery_fixture_markers, 14, 17),
            ("owned-prekeys", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers + self.recovered_lifecycle_markers
             + self.owned_dm_markers + self.owned_contact_markers + self.owned_prekey_markers,
             self.recovery_fixture_markers, 17, 20),
            ("owned-incoming", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers + self.recovered_lifecycle_markers
             + self.owned_dm_markers + self.owned_contact_markers + self.owned_prekey_markers
             + self.owned_incoming_markers,
             self.recovery_fixture_markers, 20, 23),
            ("owned-incoming-crashes", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers + self.recovered_lifecycle_markers
             + self.owned_dm_markers + self.owned_contact_markers + self.owned_prekey_markers
             + self.owned_incoming_markers + self.owned_incoming_crash_markers,
             self.recovery_fixture_markers, 21, 24),
            ("owned-incoming-ack", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers + self.recovered_lifecycle_markers
             + self.owned_dm_markers + self.owned_contact_markers + self.owned_prekey_markers
             + self.owned_incoming_markers + self.owned_incoming_crash_markers
             + self.owned_incoming_ack_markers,
             self.recovery_fixture_markers, 24, 27),
            ("owned-incoming-ack-crashes", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers + self.recovered_lifecycle_markers
             + self.owned_dm_markers + self.owned_contact_markers + self.owned_prekey_markers
             + self.owned_incoming_markers + self.owned_incoming_crash_markers
             + self.owned_incoming_ack_markers + self.owned_incoming_ack_crash_markers,
             self.recovery_fixture_markers, 25, 28),
            ("owned-received-ack", self.original_recovery_markers + self.interruption_recovery_markers
             + self.recovered_unlock_markers + self.recovered_lifecycle_markers
             + self.owned_dm_markers + self.owned_contact_markers + self.owned_prekey_markers
             + self.owned_incoming_markers + self.owned_incoming_crash_markers
             + self.owned_incoming_ack_markers + self.owned_incoming_ack_crash_markers
             + self.owned_received_ack_markers,
             self.recovery_fixture_markers, 28, 31),
        )
        for release, normal_markers, fixture_markers, normal_count, fixture_count in releases:
            for fixture, expected_count in ((False, normal_count), (True, fixture_count)):
                old_markers = normal_markers + (fixture_markers if fixture else ())
                self.assertEqual(len(old_markers), expected_count)

                def finish(test_root, index):
                    if index == 3:
                        for name, payload in old_markers:
                            marker = test_root / name
                            marker.write_bytes(payload)
                            marker.chmod(0o600)
                    return 0

                with self.subTest(release=release, fixture=fixture):
                    result = self.run_mocked_recovery_child(fixture=fixture, stage_effect=finish)
                    self.assertEqual(result.result, 1)
                    self.assertTrue(result.output.endswith("NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID\n"))
                    self.assertNotIn("_RECOVERY_OK", result.output)
                    self.assertEqual(result.output.count("_STAGE_OK"), 2)
                    result.daemon.terminate.assert_called_once_with()

    def test_recovery_fixture_cannot_reuse_only_native_completion_set(self) -> None:
        def finish(test_root, index):
            if index == 3:
                self.write_recovery_markers(test_root, fixture=False)
            return 0
        result = self.run_mocked_recovery_child(fixture=True, stage_effect=finish)
        self.assertEqual(result.result, 1)
        self.assertTrue(result.output.endswith("NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID\n"))
        self.assertNotIn("_RECOVERY_OK", result.output)

    def test_recovery_stage_failure_or_timeout_cannot_be_overridden_by_valid_markers(self) -> None:
        for failure in ("nonzero", "timeout", "oserror"):
            def finish(test_root, index):
                if index == 3:
                    self.write_recovery_markers(test_root, fixture=True)
                    if failure == "timeout":
                        raise harness.subprocess.TimeoutExpired("fixed-recovery-test", harness.TIMEOUT)
                    if failure == "oserror":
                        raise OSError("synthetic bounded failure")
                    return 1
                return 0
            with self.subTest(failure=failure):
                result = self.run_mocked_recovery_child(stage_effect=finish)
                self.assertEqual(result.result, 1)
                self.assertNotIn("_RECOVERY_OK", result.output)
                self.assertEqual(result.output.count("_STAGE_OK"), 2)
                self.assertTrue(result.output.endswith({
                    "nonzero": "NATIVE_CUSTODY_STAGE_3_TEST_FAILED\n",
                    "timeout": "NATIVE_CUSTODY_STAGE_3_TEST_TIMEOUT\n",
                    "oserror": "NATIVE_CUSTODY_STAGE_3_FAILED\n",
                }[failure]))
                result.daemon.terminate.assert_called_once_with()
                result.daemon.wait.assert_called_once_with(timeout=5)

    def test_recovery_does_not_start_after_either_baseline_stage_fails(self) -> None:
        for failed_stage in (1, 2):
            def finish(test_root, index):
                return 1 if index == failed_stage else 0
            with self.subTest(failed_stage=failed_stage):
                result = self.run_mocked_recovery_child(stage_effect=finish)
                self.assertEqual(result.result, 1)
                self.assertEqual(len(result.calls), 1 + failed_stage)
                self.assertEqual(result.output.count("_STAGE_OK"), failed_stage - 1)
                self.assertNotIn("_RECOVERY_OK", result.output)
                result.stages[2].wait.assert_not_called()
                result.daemon.terminate.assert_called_once_with()

    def test_recovery_diagnostic_ids_are_literal_stable_and_complete(self) -> None:
        self.assertEqual(harness.ENDPOINT_RECOVERY_DIAGNOSTIC_IDS, self.recovery_diagnostic_ids)
        self.assertEqual(set(self.recovery_diagnostic_ids.values()), set(range(43)))
        self.assertEqual(set(self.recovery_diagnostic_ids),
                         {name for name, _ in self.required_recovery_markers(fixture=True)})

    def test_received_ack_crash_bit_follows_retained_fixture_ids_not_native_tuple_position(self) -> None:
        name, payload = self.owned_received_ack_crash_markers[0]
        self.assertEqual(self.recovery_markers.index((name, payload)), 28)
        self.assertEqual(harness.ENDPOINT_RECOVERY_DIAGNOSTIC_IDS[name], 31)
        self.assertEqual(
            {marker: harness.ENDPOINT_RECOVERY_DIAGNOSTIC_IDS[marker]
             for marker, _ in self.recovery_fixture_markers},
            {"native-recovery-custody-refusals.ready": 28,
             "native-recovered-custody-refusals.ready": 29,
             "native-recovered-controller-custody.ready": 30},
        )
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            self.write_recovery_markers(root, fixture=True)
            for marker, _ in self.owned_received_ack_crash_markers + self.recovery_fixture_markers:
                (root / marker).unlink()
            self.assertEqual(harness._recovery_failure_progress(root),
                             ("MISSING_V1_0000000080000000", "INVALID_V1_0000000000000000"))
            self.assertEqual(harness._recovery_failure_progress(root, fixture=True),
                             ("MISSING_V1_00000000F0000000", "INVALID_V1_0000000000000000"))
            (root / name).write_bytes(b"X" + payload[1:])
            (root / name).chmod(0o600)
            self.assertEqual(harness._recovery_failure_progress(root, fixture=True),
                             ("MISSING_V1_0000000070000000", "INVALID_V1_0000000080000000"))

    def test_recovery_progress_each_required_marker_has_its_exact_missing_or_invalid_bit(self) -> None:
        for fixture in (False, True):
            for name, payload in self.required_recovery_markers(fixture=fixture):
                for missing in (False, True):
                    with self.subTest(fixture=fixture, marker_id=self.recovery_diagnostic_ids[name],
                                      missing=missing), tempfile.TemporaryDirectory() as value:
                        root = Path(value)
                        self.write_recovery_markers(root, fixture=fixture)
                        path = root / name
                        if missing:
                            path.unlink()
                        else:
                            path.write_bytes(b"X" + payload[1:])
                        bit = 1 << self.recovery_diagnostic_ids[name]
                        expected = (f"MISSING_V1_{bit if missing else 0:016X}",
                                    f"INVALID_V1_{0 if missing else bit:016X}")
                        self.assertEqual(harness._recovery_failure_progress(root, fixture=fixture), expected)

    def test_recovery_progress_valid_and_empty_masks_exclude_unselected_fixture_records(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            self.assertEqual(harness._recovery_failure_progress(root),
                             ("MISSING_V1_000007FF8FFFFFFF", "INVALID_V1_0000000000000000"))
            self.assertEqual(harness._recovery_failure_progress(root, fixture=True),
                             ("MISSING_V1_000007FFFFFFFFFF", "INVALID_V1_0000000000000000"))
            self.write_recovery_markers(root, fixture=False)
            for name, _ in self.recovery_fixture_markers:
                (root / name).mkdir(mode=0o700)
            (root / "unselected-public-fixture").write_bytes(b"not diagnostic authority")
            with mock.patch.object(harness, "_read_restart_request",
                                   wraps=harness._read_restart_request) as reader:
                self.assertEqual(harness._recovery_failure_progress(root),
                                 ("MISSING_V1_0000000000000000", "INVALID_V1_0000000000000000"))
            self.assertEqual({call.args[0].name for call in reader.call_args_list},
                             {name for name, _ in self.recovery_markers})
            self.assertEqual(reader.call_count, 40)
            self.assertEqual(harness._recovery_failure_progress(root, fixture=True),
                             ("MISSING_V1_0000000000000000", "INVALID_V1_0000000070000000"))

    def test_recovery_progress_mixed_masks_are_independent_of_marker_and_mapping_order(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            self.write_recovery_markers(root, fixture=True)
            missing = {0, 17, 30, 31}
            invalid = {3, 25, 28}
            for name, bit in self.recovery_diagnostic_ids.items():
                if bit in missing:
                    (root / name).unlink()
                elif bit in invalid:
                    (root / name).write_bytes(b"invalid public fixture")
            expected = (f"MISSING_V1_{sum(1 << bit for bit in missing):016X}",
                        f"INVALID_V1_{sum(1 << bit for bit in invalid):016X}")
            self.assertEqual(harness._recovery_failure_progress(root, fixture=True), expected)
            with mock.patch.object(harness, "ENDPOINT_RECOVERY_MARKERS", tuple(reversed(self.recovery_markers))), \
                 mock.patch.object(harness, "ENDPOINT_RECOVERY_FIXTURE_MARKERS", tuple(reversed(self.recovery_fixture_markers))), \
                 mock.patch.object(harness, "ENDPOINT_RECOVERY_DIAGNOSTIC_IDS",
                                   dict(reversed(tuple(self.recovery_diagnostic_ids.items())))):
                self.assertEqual(harness._recovery_failure_progress(root, fixture=True), expected)

    def test_recovery_progress_invalid_id_contract_is_unavailable_without_reading_or_leaking(self) -> None:
        first = "native-recovery-roundtrip.ready"
        cases = []
        missing = dict(self.recovery_diagnostic_ids)
        del missing[first]
        cases.append(missing)
        for invalid in (1, -1, 64, 2 ** 128, "private-fixture-value", 1.0, True, None):
            changed = dict(self.recovery_diagnostic_ids)
            changed[first] = invalid
            cases.append(changed)
        for index, mapping in enumerate(cases):
            for fixture in (False, True):
                with self.subTest(case=index, fixture=fixture), \
                     mock.patch.object(harness, "ENDPOINT_RECOVERY_DIAGNOSTIC_IDS", mapping), \
                     mock.patch.object(harness, "_read_restart_request") as reader, \
                     redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(harness._recovery_failure_progress(Path("unused-public-fixture"), fixture=fixture),
                                     ("UNAVAILABLE_V1",))
                reader.assert_not_called()
                self.assertEqual(output.getvalue(), "")
        with mock.patch.object(harness, "ENDPOINT_RECOVERY_MARKERS",
                               (("private-fixture-path\nNATIVE_CUSTODY_RUN_OK", b"unused"),)), \
             mock.patch.object(harness, "_read_restart_request") as reader:
            self.assertEqual(harness._recovery_failure_progress(Path("unused-public-fixture")),
                             ("UNAVAILABLE_V1",))
        reader.assert_not_called()

    def test_recovery_progress_native_contract_does_not_depend_on_unselected_fixture_ids(self) -> None:
        mapping = dict(self.recovery_diagnostic_ids)
        mapping["native-recovered-controller-custody.ready"] = "unselected-public-fixture"
        mapping["unused-retained-diagnostic-id"] = 63
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            self.write_recovery_markers(root, fixture=False)
            with mock.patch.object(harness, "ENDPOINT_RECOVERY_DIAGNOSTIC_IDS", mapping):
                self.assertEqual(harness._recovery_failure_progress(root),
                                 ("MISSING_V1_0000000000000000", "INVALID_V1_0000000000000000"))
                with mock.patch.object(harness, "_read_restart_request") as reader:
                    self.assertEqual(harness._recovery_failure_progress(root, fixture=True),
                                     ("UNAVAILABLE_V1",))
                reader.assert_not_called()

    def test_recovery_progress_last_available_bit_stays_exactly_sixteen_hex_digits(self) -> None:
        name, payload = self.recovery_markers[0]
        mapping = dict(self.recovery_diagnostic_ids)
        mapping[name] = 63
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            self.write_recovery_markers(root, fixture=True)
            (root / name).unlink()
            with mock.patch.object(harness, "ENDPOINT_RECOVERY_DIAGNOSTIC_IDS", mapping):
                self.assertEqual(harness._recovery_failure_progress(root, fixture=True),
                                 ("MISSING_V1_8000000000000000", "INVALID_V1_0000000000000000"))
                (root / name).write_bytes(b"X" + payload[1:])
                (root / name).chmod(0o600)
                self.assertEqual(harness._recovery_failure_progress(root, fixture=True),
                                 ("MISSING_V1_0000000000000000", "INVALID_V1_8000000000000000"))

    def test_recovery_progress_empty_or_over_bound_marker_contract_never_reads_files(self) -> None:
        for markers in ((), (self.recovery_markers[0],) * 65):
            with self.subTest(count=len(markers)), \
                 mock.patch.object(harness, "ENDPOINT_RECOVERY_MARKERS", markers), \
                 mock.patch.object(harness, "_read_restart_request") as reader:
                self.assertEqual(harness._recovery_failure_progress(Path("unused-public-fixture")),
                                 ("UNAVAILABLE_V1",))
            reader.assert_not_called()

    def test_recovery_progress_rejects_file_shapes_and_payload_injection_without_echo(self) -> None:
        name, payload = self.recovery_markers[0]
        shapes = ("empty", "altered", "truncated", "trailing", "duplicate", "oversize",
                  "injection", "mode", "symlink", "dangling", "hardlink", "directory", "fifo")
        for shape in shapes:
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as value:
                root = Path(value)
                self.write_recovery_markers(root, fixture=True)
                path = root / name
                if shape in ("symlink", "dangling", "directory", "fifo"):
                    path.unlink()
                    if shape in ("symlink", "dangling"):
                        target = root / "public-fixture-target"
                        if shape == "symlink":
                            target.write_bytes(payload)
                            target.chmod(0o600)
                        path.symlink_to(target)
                    elif shape == "directory":
                        path.mkdir(mode=0o700)
                    else:
                        os.mkfifo(path, 0o600)
                elif shape == "mode":
                    path.chmod(0o644)
                elif shape == "hardlink":
                    (root / "public-fixture-alias").hardlink_to(path)
                else:
                    contents = {
                        "empty": b"", "altered": b"X" + payload[1:], "truncated": payload[:-1],
                        "trailing": payload + b"\n", "duplicate": payload + payload,
                        "oversize": b"public-oversize-fixture" * 4096,
                        "injection": b"\xff\x00private-fixture-value\nNATIVE_CUSTODY_RUN_OK\n",
                    }
                    path.write_bytes(contents[shape])
                real_open = os.open

                def bounded_open(candidate, flags, *args, **kwargs):
                    # Guard before the real FIFO open: regression must fail,
                    # not turn this ordinary test into an unbounded wait.
                    self.assertTrue(flags & os.O_NONBLOCK)
                    self.assertTrue(flags & os.O_NOFOLLOW)
                    return real_open(candidate, flags, *args, **kwargs)

                with mock.patch.object(harness.os, "open", side_effect=bounded_open), \
                     redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(harness._recovery_failure_progress(root, fixture=True),
                                     ("MISSING_V1_0000000000000000", "INVALID_V1_0000000000000001"))
                self.assertEqual(output.getvalue(), "")

    def test_recovery_progress_wrong_owner_and_reader_errors_never_echo_values(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            self.write_recovery_markers(root, fixture=False)
            metadata = (root / self.recovery_markers[0][0]).stat()
            real_fstat = os.fstat

            def wrong_owner(descriptor):
                current = real_fstat(descriptor)
                if (current.st_dev, current.st_ino) == (metadata.st_dev, metadata.st_ino):
                    return SimpleNamespace(st_mode=current.st_mode, st_uid=os.getuid() + 1,
                                           st_nlink=current.st_nlink, st_size=current.st_size)
                return current

            with mock.patch.object(harness.os, "fstat", side_effect=wrong_owner):
                self.assertEqual(harness._recovery_failure_progress(root),
                                 ("MISSING_V1_0000000000000000", "INVALID_V1_0000000000000001"))
            for error in (OSError("private-fixture-path\nNATIVE_CUSTODY_RUN_OK"),
                          ValueError("private-fixture-value\nNATIVE_CUSTODY_RUN_OK")):
                with self.subTest(error_type=type(error).__name__), \
                     mock.patch.object(harness, "_read_restart_request", side_effect=error), \
                     redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(harness._recovery_failure_progress(root),
                                     ("MISSING_V1_0000000000000000", "INVALID_V1_000007FF8FFFFFFF"))
                self.assertEqual(output.getvalue(), "")

    def test_fixture_capacity_contract_is_literal_ordered_and_not_completion_authority(self) -> None:
        self.assertEqual(harness.FIXTURE_CAPACITY_MARKERS, self.fixture_capacity_markers)
        names = {name for _, name, _ in self.fixture_capacity_markers}
        self.assertEqual(len(names), 3)
        self.assertTrue(names.isdisjoint(name for name, _ in self.required_recovery_markers(fixture=True)))
        self.assertTrue(names.isdisjoint(harness.ENDPOINT_RECOVERY_DIAGNOSTIC_IDS))

    def test_fixture_capacity_missing_valid_and_unknown_extra_read_only_three_fixed_markers(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            self.assertEqual(harness._fixture_capacity_progress(root),
                             ("ITEMS_V1_UNOBSERVED", "SESSIONS_V1_UNOBSERVED", "PENDING_V1_UNOBSERVED"))
            self.write_fixture_capacity_markers(root)
            (root / "fixture-capacity-unknown.ready").write_bytes(b"\xffprivate-fixture-value\n")
            with mock.patch.object(harness, "_read_restart_request",
                                   wraps=harness._read_restart_request) as reader, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(harness._fixture_capacity_progress(root),
                                 ("ITEMS_V1_OBSERVED", "SESSIONS_V1_OBSERVED", "PENDING_V1_OBSERVED"))
            self.assertEqual(reader.call_args_list,
                             [mock.call(root / name, payload) for _, name, payload in self.fixture_capacity_markers])
            self.assertEqual(output.getvalue(), "")

    def test_fixture_capacity_payloads_cannot_substitute_for_another_kind(self) -> None:
        for index, (_, name, _) in enumerate(self.fixture_capacity_markers):
            for alternate, (_, _, payload) in enumerate(self.fixture_capacity_markers):
                if index == alternate:
                    continue
                with self.subTest(kind=index, alternate=alternate), tempfile.TemporaryDirectory() as value:
                    root = Path(value)
                    self.write_fixture_capacity_markers(root)
                    (root / name).write_bytes(payload)
                    expected = tuple(f"{kind}_V1_{'UNAVAILABLE' if offset == index else 'OBSERVED'}"
                                     for offset, (kind, _, _) in enumerate(self.fixture_capacity_markers))
                    self.assertEqual(harness._fixture_capacity_progress(root), expected)

    def test_fixture_capacity_unsafe_shapes_and_injected_payloads_are_bounded_and_redacted(self) -> None:
        shapes = ("empty", "altered", "truncated", "trailing", "duplicate", "oversize", "injection",
                  "mode", "symlink", "dangling", "hardlink", "directory", "fifo")
        for index, (_, name, payload) in enumerate(self.fixture_capacity_markers):
            for shape in shapes:
                with self.subTest(kind=index, shape=shape), tempfile.TemporaryDirectory() as value:
                    root = Path(value)
                    self.write_fixture_capacity_markers(root)
                    path = root / name
                    if shape in ("symlink", "dangling", "directory", "fifo"):
                        path.unlink()
                        if shape in ("symlink", "dangling"):
                            target = root / "public-fixture-target"
                            if shape == "symlink":
                                target.write_bytes(payload)
                                target.chmod(0o600)
                            path.symlink_to(target)
                        elif shape == "directory":
                            path.mkdir(mode=0o700)
                        else:
                            os.mkfifo(path, 0o600)
                    elif shape == "hardlink":
                        (root / "public-fixture-alias").hardlink_to(path)
                    elif shape == "mode":
                        path.chmod(0o644)
                    else:
                        contents = {
                            "empty": b"", "altered": b"X" + payload[1:], "truncated": payload[:-1],
                            "trailing": payload + b"\n", "duplicate": payload + payload,
                            "oversize": b"public-oversize-fixture" * 4096,
                            "injection": b"\xff\x00private-fixture-value\nNATIVE_CUSTODY_RUN_OK\n",
                        }
                        path.write_bytes(contents[shape])
                    real_open = os.open

                    def bounded_open(candidate, flags, *args, **kwargs):
                        # Refuse a regression before the real FIFO open can wait.
                        self.assertTrue(flags & os.O_NONBLOCK)
                        self.assertTrue(flags & os.O_NOFOLLOW)
                        return real_open(candidate, flags, *args, **kwargs)

                    expected = tuple(f"{kind}_V1_{'UNAVAILABLE' if offset == index else 'OBSERVED'}"
                                     for offset, (kind, _, _) in enumerate(self.fixture_capacity_markers))
                    with mock.patch.object(harness.os, "open", side_effect=bounded_open), \
                         redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(harness._fixture_capacity_progress(root), expected)
                    self.assertEqual(output.getvalue(), "")

    def test_fixture_capacity_wrong_uid_is_unavailable_without_discarding_other_observations(self) -> None:
        for index, (_, name, _) in enumerate(self.fixture_capacity_markers):
            with self.subTest(kind=index), tempfile.TemporaryDirectory() as value:
                root = Path(value)
                self.write_fixture_capacity_markers(root)
                metadata = (root / name).stat()
                real_fstat = os.fstat

                def wrong_owner(descriptor):
                    current = real_fstat(descriptor)
                    if (current.st_dev, current.st_ino) == (metadata.st_dev, metadata.st_ino):
                        return SimpleNamespace(st_mode=current.st_mode, st_uid=os.getuid() + 1,
                                               st_nlink=current.st_nlink, st_size=current.st_size)
                    return current

                expected = tuple(f"{kind}_V1_{'UNAVAILABLE' if offset == index else 'OBSERVED'}"
                                 for offset, (kind, _, _) in enumerate(self.fixture_capacity_markers))
                with mock.patch.object(harness.os, "fstat", side_effect=wrong_owner), \
                     redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(harness._fixture_capacity_progress(root), expected)
                self.assertEqual(output.getvalue(), "")

    def test_fixture_capacity_reader_errors_are_redacted_and_other_kinds_are_still_observed(self) -> None:
        for index, (_, name, _) in enumerate(self.fixture_capacity_markers):
            for error in (OSError("private-fixture-path\nNATIVE_CUSTODY_RUN_OK"),
                          ValueError("private-fixture-value\nNATIVE_CUSTODY_RUN_OK")):
                with self.subTest(kind=index, error_type=type(error).__name__), tempfile.TemporaryDirectory() as value:
                    root = Path(value)
                    self.write_fixture_capacity_markers(root)
                    real_reader = harness._read_restart_request

                    def failing_reader(path, payload):
                        if path.name == name:
                            raise error
                        return real_reader(path, payload)

                    expected = tuple(f"{kind}_V1_{'UNAVAILABLE' if offset == index else 'OBSERVED'}"
                                     for offset, (kind, _, _) in enumerate(self.fixture_capacity_markers))
                    with mock.patch.object(harness, "_read_restart_request", side_effect=failing_reader), \
                         redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(harness._fixture_capacity_progress(root), expected)
                    self.assertEqual(output.getvalue(), "")

    def test_fixture_capacity_labels_follow_masks_and_preserve_both_terminal_failures(self) -> None:
        for code in (0, 1):
            def finish(root, index):
                if index == 3:
                    self.write_recovery_markers(root, fixture=True)
                    self.write_fixture_capacity_markers(root)
                    (root / self.fixture_capacity_markers[1][1]).unlink()
                    (root / self.fixture_capacity_markers[2][1]).write_bytes(
                        b"private-fixture-value\nNATIVE_CUSTODY_RUN_OK\n")
                    if code == 0:
                        (root / self.recovery_markers[0][0]).unlink()
                    return code
                return 0

            with self.subTest(exit=code):
                result = self.run_mocked_recovery_child(fixture=True, stage_effect=finish)
                self.assert_recovery_diagnostic_output(
                    result, fixture=True,
                    suffixes=(f"MISSING_V1_{1 if code == 0 else 0:016X}", "INVALID_V1_0000000000000000"),
                    capacity=("ITEMS_V1_OBSERVED", "SESSIONS_V1_UNOBSERVED", "PENDING_V1_UNAVAILABLE"),
                    failure="NATIVE_CUSTODY_STAGE_3_TEST_FAILED" if code else "NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID")

    def test_native_terminal_recovery_failures_never_read_fixture_capacity(self) -> None:
        for code in (0, 1):
            def finish(root, index):
                if index == 3:
                    self.write_recovery_markers(root, fixture=False)
                    self.write_fixture_capacity_markers(root)
                    if code == 0:
                        (root / self.recovery_markers[0][0]).unlink()
                    return code
                return 0

            with self.subTest(exit=code), mock.patch.object(harness, "_fixture_capacity_progress") as capacity:
                result = self.run_mocked_recovery_child(fixture=False, stage_effect=finish)
                capacity.assert_not_called()
            self.assert_recovery_diagnostic_output(
                result, fixture=False,
                suffixes=(f"MISSING_V1_{1 if code == 0 else 0:016X}", "INVALID_V1_0000000000000000"),
                failure="NATIVE_CUSTODY_STAGE_3_TEST_FAILED" if code else "NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID")
            self.assertNotIn("CUSTODY_CAPACITY", result.output)

    def assert_recovery_diagnostic_output(self, result, *, fixture, suffixes, failure,
                                         capacity=("ITEMS_V1_UNOBSERVED", "SESSIONS_V1_UNOBSERVED",
                                                   "PENDING_V1_UNOBSERVED")):
        label = "FIXTURE_CUSTODY" if fixture else "NATIVE_CUSTODY"
        expected = f"{label}_STAGE_OK\n{label}_STAGE_OK\n"
        expected += "".join(f"{label}_RECOVERY_PROGRESS_{suffix}\n" for suffix in suffixes)
        if fixture:
            expected += "".join(f"FIXTURE_CUSTODY_CAPACITY_{suffix}\n" for suffix in capacity)
        expected += failure + "\n"
        self.assertEqual(result.result, 1)
        self.assertEqual(result.output, expected)
        for line in result.output.splitlines()[2:2 + len(suffixes)]:
            self.assertRegex(line, rf"\A{label}_RECOVERY_PROGRESS_(?:(?:MISSING|INVALID)_V1_[0-9A-F]{{16}}|UNAVAILABLE_V1)\Z")
        if fixture:
            for line in result.output.splitlines()[2 + len(suffixes):-1]:
                self.assertRegex(line, r"\AFIXTURE_CUSTODY_CAPACITY_(?:ITEMS|SESSIONS|PENDING)_V1_(?:OBSERVED|UNOBSERVED|UNAVAILABLE)\Z")
        # Reserve the outer supervisor's unchanged final RUN_FAILED line.
        full_output = result.output + f"{label}_RUN_FAILED\n"
        self.assertLessEqual(len(full_output.splitlines()), 16)
        self.assertLessEqual(len(full_output.encode("ascii")), 4096)
        result.daemon.terminate.assert_called_once_with()
        result.daemon.wait.assert_called_once_with(timeout=5)
        self.assertEqual(len(result.calls), 4)
        self.assertEqual([call.args[0] for call in result.calls[1:]],
                         harness._cargo_commands(True, endpoint_recovery=True))
        for index, call in enumerate(result.calls[1:], 1):
            self.assertEqual(call.kwargs["stdout"], harness.subprocess.DEVNULL)
            self.assertEqual(call.kwargs["stderr"], harness.subprocess.DEVNULL)
            self.assertFalse(call.kwargs.get("start_new_session", False))
            self.assertEqual(call.kwargs["env"].get("WOBBEGONG_RUN_NATIVE_RECOVERY_TEST"),
                             "1" if index == 3 else None)

    def test_recovery_terminal_failure_prints_zero_masks_but_never_becomes_success(self) -> None:
        for fixture in (False, True):
            def finish(root, index):
                if index == 3:
                    self.write_recovery_markers(root, fixture=fixture)
                    return 1
                return 0
            with self.subTest(fixture=fixture):
                result = self.run_mocked_recovery_child(fixture=fixture, stage_effect=finish)
                self.assert_recovery_diagnostic_output(
                    result, fixture=fixture,
                    suffixes=("MISSING_V1_0000000000000000", "INVALID_V1_0000000000000000"),
                    failure="NATIVE_CUSTODY_STAGE_3_TEST_FAILED")

    def test_recovery_terminal_failure_and_zero_exit_missing_records_print_exact_mixed_masks(self) -> None:
        for fixture in (False, True):
            for code in (0, 1):
                def finish(root, index):
                    if index == 3:
                        self.write_recovery_markers(root, fixture=fixture)
                        (root / self.recovery_markers[0][0]).unlink()
                        (root / self.recovery_markers[1][0]).write_bytes(
                            b"private-fixture-path\nNATIVE_CUSTODY_RUN_OK\n")
                        return code
                    return 0
                with self.subTest(fixture=fixture, code=code):
                    result = self.run_mocked_recovery_child(fixture=fixture, stage_effect=finish)
                    self.assert_recovery_diagnostic_output(
                        result, fixture=fixture,
                        suffixes=("MISSING_V1_0000000000000001", "INVALID_V1_0000000000000002"),
                        failure="NATIVE_CUSTODY_STAGE_3_TEST_FAILED" if code else "NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID")

    def test_recovery_invalid_diagnostic_contract_retains_original_terminal_failure(self) -> None:
        for fixture in (False, True):
            for code in (0, 1):
                with self.subTest(fixture=fixture, code=code), \
                     mock.patch.object(harness, "ENDPOINT_RECOVERY_DIAGNOSTIC_IDS", {}):
                    result = self.run_mocked_recovery_child(
                        fixture=fixture, stage_effect=lambda root, index: code if index == 3 else 0)
                self.assert_recovery_diagnostic_output(
                    result, fixture=fixture, suffixes=("UNAVAILABLE_V1",),
                    failure="NATIVE_CUSTODY_STAGE_3_TEST_FAILED" if code else "NATIVE_CUSTODY_RECOVERY_EVIDENCE_INVALID")

    def test_recovery_progress_is_not_observed_on_success_baseline_failure_timeout_or_spawn_error(self) -> None:
        for fixture in (False, True):
            for outcome in ("success", "baseline-one", "baseline-two", "timeout", "spawn-error", "unselected"):
                def finish(root, index):
                    if outcome == "baseline-one" and index == 1:
                        return 1
                    if outcome == "baseline-two" and index == 2:
                        return 1
                    if index == 3:
                        if outcome == "timeout":
                            raise harness.subprocess.TimeoutExpired("fixed-public-fixture", harness.TIMEOUT)
                        self.write_recovery_markers(root, fixture=fixture)
                    return 0

                def capacity_before(root):
                    self.write_fixture_capacity_markers(root)
                    (root / self.fixture_capacity_markers[1][1]).write_bytes(b"invalid fixture marker")

                with self.subTest(fixture=fixture, outcome=outcome), \
                     mock.patch.object(harness, "_recovery_failure_progress") as progress, \
                     mock.patch.object(harness, "_fixture_capacity_progress") as capacity:
                    result = self.run_mocked_recovery_child(
                        fixture=fixture, enabled=outcome != "unselected", stage_effect=finish,
                        stage_spawn_error=outcome == "spawn-error", before=capacity_before)
                    progress.assert_not_called()
                    capacity.assert_not_called()
                self.assertNotIn("RECOVERY_PROGRESS", result.output)
                self.assertNotIn("CUSTODY_CAPACITY", result.output)
                self.assertNotIn("private-fixture", result.output)
                self.assertEqual(result.result, 0 if outcome in ("success", "unselected") else 1)
                result.daemon.terminate.assert_called_once_with()
                result.daemon.wait.assert_called_once_with(timeout=5)


class SelectedRecoveryCampaignTests(unittest.TestCase):
    def test_lost_custody_progress_reports_only_fixed_bounded_checkpoints(self):
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            self.assertEqual(harness._lost_custody_progress(root), "V1_00000000")
            for step in ("offer-ready", "locked-source-ready", "locked-review-refused"):
                marker = root / f"lost-custody-{step}.ready"
                marker.write_bytes(harness.LOST_CUSTODY_PROGRESS_PAYLOAD)
                marker.chmod(0o600)
            expected = (1 << harness.LOST_CUSTODY_PROGRESS_STEPS.index("offer-ready"))
            expected |= 1 << harness.LOST_CUSTODY_PROGRESS_STEPS.index("locked-source-ready")
            expected |= 1 << harness.LOST_CUSTODY_PROGRESS_STEPS.index("locked-review-refused")
            self.assertEqual(harness._lost_custody_progress(root), f"V1_{expected:08X}")
            marker = root / "lost-custody-locked-export-refused.ready"
            marker.write_bytes(b"unexpected\n")
            marker.chmod(0o600)
            self.assertEqual(harness._lost_custody_progress(root), f"V1_{expected:08X}")

    def test_fixed_cases_select_exact_test_and_preserve_baselines(self):
        helper = NativeCustodyHarnessTests()
        temporary, directory, payloads = helper.recovery_prebuilt_fixture()
        try:
            digests = helper.recovery_digests(payloads)
            self.assertEqual(len(harness.ENDPOINT_RECOVERY_CASES), 11)
            for case, (test, name, payload) in harness.ENDPOINT_RECOVERY_CASES.items():
                for prebuilt in (False, True):
                    options = dict(endpoint_recovery=True, recovery_case=case)
                    if prebuilt:
                        options["endpoint_recovery_digest"] = digests[2]
                    commands = harness._test_commands(True, directory if prebuilt else None,
                        digests[0] if prebuilt else None, digests[1] if prebuilt else None, **options)
                    baseline = (harness._prebuilt_commands(directory, digests[:2]) if prebuilt
                                else harness._cargo_commands(True))
                    self.assertEqual(commands[:2], baseline)
                    expected = ["--exact", harness.ENDPOINT_RECOVERY_TEST + "::" + test]
                    if case not in harness.ENDPOINT_RECOVERY_NON_IGNORED_CASES:
                        expected.insert(1, "--ignored")
                    self.assertEqual(commands[2][-len(expected):], expected)
                    self.assertNotIn("--include-ignored", commands[2])
                    self.assertEqual(harness._recovery_markers(True, case), ((name, payload),))
        finally:
            temporary.cleanup()

    def test_unknown_or_unselected_case_refuses_before_allocation(self):
        for case in ("", "arbitrary::test", "../../path", "route-issuance-roundtrip"):
            with self.assertRaises(ValueError):
                harness._test_commands(True, None, None, None, recovery_case=case)
        with self.assertRaises(ValueError):
            harness._test_commands(True, None, None, None, endpoint_recovery=True, recovery_case="unknown")
        with mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, redirect_stdout(io.StringIO()) as output:
            self.assertEqual(harness.main(["--recovery-case", "route-issuance-roundtrip"]), 1)
        allocate.assert_not_called()
        self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_RECOVERY_CASE_INVALID\n")
        with self.assertRaises(ValueError):
            harness._recovery_markers(False, "lost-custody")
        self.assertEqual(harness._recovery_markers(True, "lost-custody"),
                         (("native-recovery-custody-refusals.ready",
                           b"native-recovery-custody-refusals-v1\n"),))
        with mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, redirect_stdout(io.StringIO()) as output:
            self.assertEqual(harness.main(["--endpoint-recovery", "--recovery-case", "lost-custody"]), 1)
        allocate.assert_not_called()
        self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_RECOVERY_FIXTURE_REQUIRED\n")

    def test_cli_forwards_one_case_through_parent_and_child(self):
        for case in harness.ENDPOINT_RECOVERY_CASES:
            fixture_args = ["--fixture"] if case == "lost-custody" else []
            with mock.patch.object(harness, "_which", return_value="tool"), \
                 mock.patch.object(harness, "_run_private_group", return_value=0) as group, \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(harness.main(["--offline", *fixture_args, "--endpoint-recovery", "--recovery-case", case]), 0)
            command, env = group.call_args.args
            self.assertEqual(command.count("--recovery-case"), 1)
            self.assertEqual(command[command.index("--recovery-case") + 1], case)
            self.assertEqual("--fixture" in command, case == "lost-custody")
            self.assertNotIn("WOBBEGONG_RUN_NATIVE_RECOVERY_TEST", env)
            with mock.patch.object(harness, "_child", return_value=0) as child:
                self.assertEqual(harness.main(["--internal-child", "--offline", *fixture_args, "--endpoint-recovery",
                    "--recovery-case", case, "--root", "/tmp/fixed", "--test-root", "/tmp/fixed/tests",
                    "--runtime", "/tmp/fixed/runtime", "--marker", "/tmp/fixed/private-marker"]), 0)
            self.assertEqual(child.call_args.kwargs["recovery_case"], case)

    def test_case_requires_exact_marker_and_zero_exit_without_broad_success_claim(self):
        helper = NativeCustodyHarnessTests()
        real_child = harness._child
        for case, (_, name, payload) in harness.ENDPOINT_RECOVERY_CASES.items():
            for outcome in ("valid", "missing", "wrong", "nonzero", "timeout"):
                def finish(root, index):
                    if index != 3:
                        return 0
                    if outcome != "missing":
                        path = root / name
                        path.write_bytes(payload if outcome != "wrong" else b"wrong\n")
                        path.chmod(0o600)
                    if outcome == "timeout":
                        raise harness.subprocess.TimeoutExpired("fixed-case", harness.TIMEOUT)
                    return int(outcome == "nonzero")
                with self.subTest(case=case, outcome=outcome), \
                     mock.patch.object(harness, "_child", side_effect=lambda *a, **k: real_child(*a, **k, recovery_case=case)):
                    result = helper.run_mocked_recovery_child(stage_effect=finish)
                self.assertEqual(result.result, 0 if outcome == "valid" else 1)
                self.assertEqual("FIXTURE_CUSTODY_RECOVERY_CASE_OK\n" in result.output, outcome == "valid")
                self.assertNotIn("FIXTURE_CUSTODY_RECOVERY_OK\n", result.output)
                command = result.calls[3].args[0]
                expected = (["--exact"] if case in harness.ENDPOINT_RECOVERY_NON_IGNORED_CASES
                            else ["--exact", "--ignored"])
                self.assertEqual(command[-len(expected)-1:-1], expected)
                result.boundary.close.assert_called_once_with()

    def test_selected_case_diagnostics_are_disjoint_permanent_and_bounded(self):
        expected = {"native-draft-commit-roundtrip.ready": 43, "native-draft-commit-cancellation.ready": 44,
                    "native-stored-route-roundtrip.ready": 45, "native-stored-route-cancellation.ready": 46,
                    "native-route-issuance-roundtrip.ready": 47, "native-route-issuance-cancellation.ready": 48,
                    "native-recovery-roundtrip.ready": 49,
                    "native-recovery-refusals.ready": 50,
                    "native-recovery-interruptions.ready": 51,
                    "native-recovery-publication.ready": 52,
                    "native-recovery-custody-refusals.ready": 53}
        self.assertEqual(harness.ENDPOINT_RECOVERY_CASE_DIAGNOSTIC_IDS, expected)
        self.assertTrue(set(expected.values()).isdisjoint(harness.ENDPOINT_RECOVERY_DIAGNOSTIC_IDS.values()))
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            for case, (_, name, payload) in harness.ENDPOINT_RECOVERY_CASES.items():
                bit = 1 << expected[name]
                fixture = case == "lost-custody"
                self.assertEqual(harness._recovery_failure_progress(root, fixture=fixture, recovery_case=case),
                                 (f"MISSING_V1_{bit:016X}", "INVALID_V1_0000000000000000"))
                marker = root / name
                marker.write_bytes(payload); marker.chmod(0o600)
                self.assertEqual(harness._recovery_failure_progress(root, fixture=fixture, recovery_case=case),
                                 ("MISSING_V1_0000000000000000", "INVALID_V1_0000000000000000"))
                marker.unlink(); marker.symlink_to("unrelated")
                self.assertEqual(harness._recovery_failure_progress(root, fixture=fixture, recovery_case=case),
                                 ("MISSING_V1_0000000000000000", f"INVALID_V1_{bit:016X}"))


if __name__ == "__main__":
    unittest.main()
