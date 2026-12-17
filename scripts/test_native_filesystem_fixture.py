from __future__ import annotations

import io
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, redirect_stdout
from types import SimpleNamespace
from unittest import mock

from scripts import native_filesystem_fixture as fixture
from scripts import run_native_custody_tests as runner


ENDPOINT_MARKER = b"native-filesystem-exhaustion-v3:5\n"
POST_MARKER = b"post-anchor-filesystem-v1:6\n"
POST_TEST = "platform::post_anchor_tests::native_post_anchor_exhaustion"
POST_FLAG = "WOBBEGONG_RUN_NATIVE_POST_ANCHOR_TEST"


class MountParserTests(unittest.TestCase):
    def test_mount_record_and_private_propagation_are_parsed(self) -> None:
        text = "42 1 0:99 / /tmp/fs rw,nosuid,nodev,noexec - tmpfs wobbegong-custody-test rw\n"
        record = fixture._mounts(text)[0]
        self.assertEqual(record["id"], "42")
        self.assertEqual(record["path"], "/tmp/fs")
        self.assertEqual(record["type"], "tmpfs")
        self.assertEqual(record["source"], fixture.SOURCE)
        self.assertIn("noexec", record["flags"])
        with self.assertRaises(ValueError):
            fixture._mounts("42 1 0:99 / /tmp/fs rw shared:1 - tmpfs wobbegong-custody-test rw\n")

    def test_mount_parser_rejects_malformed_empty_and_bounded_input(self) -> None:
        for value in ("", "bad", "1 2 - x", "1 2 3 4 5 6 - a b c d", "x 1 0:1 / / x - tmpfs s rw"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                fixture._mounts(value)
        with self.assertRaises(ValueError):
            fixture._mounts("1 1 0:1 / / rw - tmpfs s rw\n" * 4097)


class NamespaceTests(unittest.TestCase):
    @contextmanager
    def admitted(self):
        observations = {
            "links": {"/proc/self/ns/user": "user:[501]", "/proc/self/ns/mnt": "mnt:[601]",
                      "/proc/self/fd/11": "user:[500]", "/proc/self/fd/12": "mnt:[600]"},
            "stats": {"/proc/self/ns/user": SimpleNamespace(st_dev=7, st_ino=501),
                      "/proc/self/ns/mnt": SimpleNamespace(st_dev=7, st_ino=601)},
            "fds": {11: SimpleNamespace(st_dev=7, st_ino=500), 12: SimpleNamespace(st_dev=7, st_ino=600)},
            "maps": {"/proc/self/uid_map": "1000 1000 1\n", "/proc/self/gid_map": "1000 1000 1\n"},
        }
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(fixture.os, "readlink", side_effect=lambda p: observations["links"][p]))
            stack.enter_context(mock.patch.object(fixture.os, "stat", side_effect=lambda p: observations["stats"][p]))
            stack.enter_context(mock.patch.object(fixture.os, "fstat", side_effect=lambda fd: observations["fds"][fd]))
            stack.enter_context(mock.patch.object(fixture.os, "getuid", return_value=1000))
            stack.enter_context(mock.patch.object(fixture.os, "getgid", return_value=1000))
            stack.enter_context(mock.patch("builtins.open", side_effect=lambda p, **_kwargs: io.StringIO(observations["maps"][p])))
            observations["close"] = stack.enter_context(mock.patch.object(fixture.os, "close"))
            observations["mounts"] = stack.enter_context(mock.patch.object(fixture, "_mountinfo", return_value=[]))
            yield observations

    def test_invalid_fd_shapes_are_rejected_without_closing_stdio(self) -> None:
        for refs in ((), (3,), (3, 3), (2, 4), ("3", 4), (3, 2**31)):
            with self.subTest(refs=refs), mock.patch.object(fixture.os, "close") as close:
                with self.assertRaises(ValueError):
                    fixture._validate_namespace(refs)  # type: ignore[arg-type]
                # Shape rejection occurs before the close-finally block.
                close.assert_not_called()

    def test_references_are_closed_before_propagation_observation(self) -> None:
        with self.admitted() as observations:
            observations["mounts"].side_effect = lambda: self.assertEqual(
                observations["close"].call_args_list, [mock.call(11), mock.call(12)])
            fixture._validate_namespace((11, 12))
            observations["mounts"].assert_called_once_with()

    def test_wrong_namespace_type_identity_device_and_maps_fail_with_references_closed(self) -> None:
        cases = (
            ("links", "/proc/self/fd/11", "mnt:[500]"),
            ("links", "/proc/self/ns/user", "user:[500]"),
            ("links", "/proc/self/fd/12", "/ordinary/file"),
            ("fds", 12, SimpleNamespace(st_dev=7, st_ino=601)),
            ("fds", 11, SimpleNamespace(st_dev=9, st_ino=500)),
            ("fds", 11, SimpleNamespace(st_dev=7, st_ino=599)),
            ("maps", "/proc/self/uid_map", "1000 0 1\n"),
            ("maps", "/proc/self/gid_map", "1000 1000 2\n"),
        )
        for area, key, value in cases:
            with self.subTest(area=area, key=key), self.admitted() as observations:
                observations[area][key] = value
                with self.assertRaises(ValueError):
                    fixture._validate_namespace((11, 12))
                self.assertEqual(observations["close"].call_args_list, [mock.call(11), mock.call(12)])

    def test_proc_failure_and_root_identity_refuse_without_leaking_references(self) -> None:
        with self.admitted() as observations, mock.patch.object(fixture.os, "readlink", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                fixture._validate_namespace((11, 12))
            self.assertEqual(observations["close"].call_args_list, [mock.call(11), mock.call(12)])
        with self.admitted() as observations, mock.patch.object(fixture.os, "getuid", return_value=0):
            with self.assertRaises(ValueError):
                fixture._validate_namespace((11, 12))
            self.assertEqual(observations["close"].call_args_list, [mock.call(11), mock.call(12)])

class VolumeTests(unittest.TestCase):
    def setup_volume(self):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        volume = root / "filesystem"
        volume.mkdir(mode=0o700)
        return temporary, root, volume

    def test_volume_requires_exact_tmpfs_identity_flags_device_and_capacity(self) -> None:
        temporary, root, volume = self.setup_volume()
        try:
            record = {"root": "/", "type": "tmpfs", "source": fixture.SOURCE,
                      "flags": frozenset(("rw", "nosuid", "nodev", "noexec"))}
            capacity = SimpleNamespace(f_frsize=4096, f_blocks=fixture.VOLUME_BYTES // 4096,
                                       f_files=fixture.VOLUME_INODES)
            with mock.patch.object(fixture, "_volume_record", return_value=record), \
                 mock.patch.object(fixture, "_private_directory", return_value=True), \
                 mock.patch.object(fixture.os, "statvfs", return_value=capacity), \
                 mock.patch.object(fixture.os, "getuid", return_value=volume.stat().st_uid), \
                 mock.patch.object(Path, "stat", side_effect=[SimpleNamespace(st_dev=2), SimpleNamespace(st_dev=1)]):
                self.assertEqual(fixture._validate_volume(volume, root), record)
            for changed in ({**record, "type": "ext4"}, {**record, "flags": frozenset()},
                            {**record, "root": "/other"}):
                with self.subTest(changed=changed), mock.patch.object(fixture, "_volume_record", return_value=changed), \
                     mock.patch.object(fixture, "_private_directory", return_value=True):
                    with self.assertRaises(ValueError):
                        fixture._validate_volume(volume, root)
            duplicate = {**record, "path": fixture._mount_path(volume)}
            with mock.patch.object(fixture, "_mountinfo", return_value=[duplicate, duplicate]):
                with self.assertRaises(ValueError):
                    fixture._volume_record(volume)
        finally:
            temporary.cleanup()

    def test_capacity_and_same_device_refuse_before_test_dispatch(self) -> None:
        record = {"root": "/", "type": "tmpfs", "source": fixture.SOURCE,
                  "flags": frozenset(("rw", "nosuid", "nodev", "noexec"))}
        for block_size, blocks, inodes, device in (
            (0, 2048, 4096, 2), (131072, 64, 4096, 2),
            (4096, 4096, 4096, 2), (4096, 2048, 4097, 2),
            (4096, 2048, 4096, 1),
        ):
            capacity = SimpleNamespace(f_frsize=block_size, f_blocks=blocks, f_files=inodes)
            with self.subTest(capacity=capacity, device=device), \
                 mock.patch.object(fixture, "_volume_record", return_value=record), \
                 mock.patch.object(fixture, "_private_directory", return_value=True), \
                 mock.patch.object(fixture.os, "statvfs", return_value=capacity), \
                 mock.patch.object(Path, "stat", side_effect=[SimpleNamespace(st_dev=device), SimpleNamespace(st_dev=1)]):
                with self.assertRaises(ValueError):
                    fixture._validate_volume(Path("/private/filesystem"), Path("/private"))

    def test_private_directory_refuses_links_modes_parent_and_owner(self) -> None:
        temporary, root, volume = self.setup_volume()
        try:
            self.assertTrue(fixture._private_directory(volume, root))
            self.assertFalse(fixture._private_directory(volume, root / "other"))
            volume.chmod(0o755)
            self.assertFalse(fixture._private_directory(volume, root))
            volume.chmod(0o700)
            linked = root / "linked"
            linked.symlink_to(volume, target_is_directory=True)
            self.assertFalse(fixture._private_directory(linked, root))
            with mock.patch.object(fixture.os, "getuid", return_value=os.getuid() + 1):
                self.assertFalse(fixture._private_directory(volume, root))
        finally:
            temporary.cleanup()


class StageTests(unittest.TestCase):
    def setUp(self):
        clock = mock.patch.object(fixture, "time", SimpleNamespace(monotonic=mock.Mock(return_value=100.0)))
        clock.start()
        self.addCleanup(clock.stop)

    def context(self):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        (root / "filesystem").mkdir(mode=0o700)
        test_root = root / "tests"
        test_root.mkdir(mode=0o700)
        return temporary, root, test_root

    def assert_marker_stage(self, payload: bytes | None, expected_result: int,
                            child_code: int = 0) -> None:
        temporary, root, test_root = self.context()
        try:
            marker_path = test_root / "filesystem-complete.ready"
            child = mock.Mock(pid=7)
            child.poll.return_value = child_code
            post_child = mock.Mock(pid=8)
            post_child.poll.return_value = 0
            post_path = test_root / "post-anchor-filesystem-complete.ready"

            def post_completed(*args, **kwargs):
                self.assertFalse(os.path.lexists(post_path))
                with post_path.open("xb") as stream:
                    stream.write(POST_MARKER)
                post_path.chmod(0o600)
                return 0

            post_child.wait.side_effect = post_completed

            def completed(*args, **kwargs):
                # Publish only after stage admission, as the owned worker does.
                self.assertFalse(marker_path.exists())
                if payload is not None:
                    with marker_path.open("xb") as stream:
                        stream.write(payload)
                    marker_path.chmod(0o600)
                return child_code

            child.wait.side_effect = completed
            marker = mock.Mock(wraps=runner._read_restart_request)
            with mock.patch.object(fixture, "_validate_namespace"), \
                 mock.patch.object(fixture, "_private_directory", return_value=True), \
                 mock.patch.object(fixture, "_volume_record", return_value=None), \
                 mock.patch.object(fixture, "_validate_volume", return_value={"id": "1"}), \
                 mock.patch.object(fixture.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run, \
                 mock.patch.object(fixture.subprocess, "Popen", side_effect=[child, post_child]) as popen, \
                 mock.patch.object(fixture.os, "environ", {"PATH": "private"}), \
                 redirect_stdout(io.StringIO()) as output:
                result = fixture.run_stage(root, test_root, ["fixed"], marker, (11, 12),
                                           repository_command=["fixed-repository"])
            self.assertEqual(result, expected_result)
            self.assertEqual(output.getvalue(),
                             "NATIVE_CUSTODY_POST_ANCHOR_OK\nNATIVE_CUSTODY_FILESYSTEM_OK\n"
                             if expected_result == 0 else "NATIVE_CUSTODY_FILESYSTEM_FAILED\n")
            self.assertEqual(popen.call_count, 2 if expected_result == 0 else 1)
            child.wait.assert_called_once_with(timeout=fixture.STAGE_TIMEOUT)
            child.kill.assert_not_called()
            self.assertEqual(run.call_count, 2, "stage must mount and unmount")
            if child_code == 0:
                expected = [mock.call(marker_path, ENDPOINT_MARKER)]
                if expected_result == 0:
                    expected.append(mock.call(post_path, POST_MARKER))
                    post_child.wait.assert_called_once_with(timeout=fixture.STAGE_TIMEOUT)
                else:
                    post_child.wait.assert_not_called()
                self.assertEqual(marker.call_args_list, expected)
            else:
                marker.assert_not_called()
                self.assertTrue(runner._read_restart_request(
                    marker_path, b"native-filesystem-exhaustion-v3:5\n"))
        finally:
            temporary.cleanup()

    def test_exact_versioned_five_case_marker_allows_zero_exit_stage(self) -> None:
        self.assertEqual(fixture.MARKER, b"native-filesystem-exhaustion-v3:5\n")
        self.assert_marker_stage(b"native-filesystem-exhaustion-v3:5\n", 0)

    def test_old_wrong_count_version_partial_and_missing_markers_reject_zero_exit_stage(self) -> None:
        for payload in (
            b"native-filesystem-exhaustion-ok\n",
            # The old five-case binary did not require exact SQL capacity
            # diagnostics and cannot satisfy the new evidence contract.
            b"native-filesystem-exhaustion-v2:5\n",
            b"native-filesystem-exhaustion-v2:4\n",
            b"native-filesystem-exhaustion-v2:6\n",
            b"native-filesystem-exhaustion-v1:5\n",
            b"native-filesystem-exhaustion-v3:4\n",
            b"native-filesystem-exhaustion-v3:6\n",
            b"native-filesystem-exhaustion-v4:5\n",
            b"native-filesystem-exhaustion-v2:5",
            b"native-filesystem-exhaustion-v2:",
            b"native-filesystem-exhaustion-v3:5",
            b"native-filesystem-exhaustion-v3:",
            b"native-filesystem-exhaustion-v3:5\ntrailing",
            b"",
            None,
        ):
            with self.subTest(payload=payload):
                self.assert_marker_stage(payload, 1)

    def test_exact_marker_cannot_override_failed_or_signalled_child(self) -> None:
        for child_code in (1, -9):
            with self.subTest(child_code=child_code):
                self.assert_marker_stage(b"native-filesystem-exhaustion-v3:5\n", 1, child_code)

    def test_success_waits_for_child_before_unmount_and_requires_marker(self) -> None:
        temporary, root, test_root = self.context()
        try:
            child = mock.Mock(pid=7)
            child.poll.return_value = 0
            child.wait.return_value = 0
            post_child = mock.Mock(pid=8)
            post_child.poll.return_value = 0
            events = []
            run = mock.Mock(returncode=0)
            record = {"id": "1"}
            def mounted(*args, **kwargs):
                events.append("mount")
                return run
            def validated(*args, **kwargs):
                events.append("validate")
                return record
            def waited(*args, **kwargs):
                events.append("wait")
                return 0
            child.wait.side_effect = waited
            post_child.wait.side_effect = lambda **_kwargs: events.append("post-wait") or 0
            def unmount(*args, **kwargs):
                events.append("unmount")
                return run
            calls = 0
            def command(*args, **kwargs):
                nonlocal calls
                calls += 1
                return mounted(*args, **kwargs) if calls == 1 else unmount(*args, **kwargs)
            with mock.patch.object(fixture, "_validate_namespace"), \
                 mock.patch.object(fixture, "_private_directory", return_value=True), \
                 mock.patch.object(fixture, "_volume_record", side_effect=[None, None]), \
                 mock.patch.object(fixture.subprocess, "run", side_effect=command), \
                 mock.patch.object(fixture, "_validate_volume", side_effect=validated), \
                 mock.patch.object(fixture.subprocess, "Popen", side_effect=[child, post_child]), \
                 mock.patch.object(fixture.os, "environ", {"PATH": "private"}), \
                 redirect_stdout(io.StringIO()) as output:
                result = fixture.run_stage(root, test_root, ["fixed"], lambda p, m: True, (11, 12),
                                           repository_command=["fixed-repository"])
            self.assertEqual(result, 0)
            self.assertLess(events.index("wait"), events.index("unmount"))
            self.assertLess(events.index("wait"), events.index("post-wait"))
            self.assertLess(events.index("post-wait"), events.index("unmount"))
            child.kill.assert_not_called()
            post_child.kill.assert_not_called()
            self.assertEqual(output.getvalue(),
                             "NATIVE_CUSTODY_POST_ANCHOR_OK\nNATIVE_CUSTODY_FILESYSTEM_OK\n")
        finally:
            temporary.cleanup()

    def test_mount_failure_and_marker_failure_report_no_success(self) -> None:
        for marker_ok, mount_code in ((False, 0), (True, 1)):
            temporary, root, test_root = self.context()
            try:
                child = mock.Mock(pid=7)
                child.poll.return_value = 0
                child.wait.return_value = 0
                result = SimpleNamespace(returncode=mount_code)
                marker = mock.Mock(return_value=marker_ok)
                with mock.patch.object(fixture, "_validate_namespace"), \
                     mock.patch.object(fixture, "_private_directory", return_value=True), \
                     mock.patch.object(fixture, "_volume_record", return_value=None), \
                     mock.patch.object(fixture, "_validate_volume", return_value={"id": "1"}), \
                     mock.patch.object(fixture.subprocess, "run", return_value=result), \
                     mock.patch.object(fixture.subprocess, "Popen", return_value=child) as popen, \
                     mock.patch("builtins.print"):
                    self.assertEqual(fixture.run_stage(root, test_root, ["fixed"], marker, (11, 12),
                                                      repository_command=["fixed-repository"]), 1)
                if mount_code:
                    popen.assert_not_called()
                    marker.assert_not_called()
                else:
                    popen.assert_called_once()
                    marker.assert_called_once_with(test_root / "filesystem-complete.ready", fixture.MARKER)
                    child.wait.assert_called_once_with(timeout=fixture.STAGE_TIMEOUT)
            finally:
                temporary.cleanup()

    def test_child_timeout_is_killed_and_reaped_and_unmount_failure_fails(self) -> None:
        temporary, root, test_root = self.context()
        try:
            child = mock.Mock(pid=7)
            child.poll.return_value = None
            child.wait.side_effect = [subprocess.TimeoutExpired("fixed", 1), 0]
            with mock.patch.object(fixture, "_validate_namespace"), \
                 mock.patch.object(fixture, "_private_directory", return_value=True), \
                 mock.patch.object(fixture, "_volume_record", side_effect=[None, {"id": "1"}, {"id": "1"}]), \
                 mock.patch.object(fixture.subprocess, "run", return_value=SimpleNamespace(returncode=0)), \
                 mock.patch.object(fixture, "_validate_volume", return_value={"id": "1"}), \
                 mock.patch.object(fixture.subprocess, "Popen", return_value=child), \
                 mock.patch("builtins.print"):
                self.assertEqual(fixture.run_stage(root, test_root, ["fixed"], lambda p, m: True, (11, 12),
                                                  repository_command=["fixed-repository"]), 1)
            child.kill.assert_called_once_with()
            self.assertEqual(child.wait.call_count, 2)
        finally:
            temporary.cleanup()

    def test_nonzero_child_changed_mount_failed_unmount_and_reap_cannot_report_success(self) -> None:
        for fault in ("child", "changed", "unmount", "retained", "reap", "stale-marker"):
            temporary, root, test_root = self.context()
            try:
                child = mock.Mock()
                child.poll.return_value = None if fault == "reap" else 0
                child.wait.side_effect = ([subprocess.TimeoutExpired("owned-child", 300),
                                           subprocess.TimeoutExpired("owned-child", 5)] if fault == "reap"
                                          else [7 if fault == "child" else 0])
                post_child = mock.Mock(pid=8)
                post_child.poll.return_value = 0
                post_child.wait.return_value = 0
                record = {"id": "1"}
                marker = mock.Mock(return_value=True)
                with mock.patch.object(fixture, "_validate_namespace"), \
                     mock.patch.object(fixture, "_private_directory", return_value=True), \
                     mock.patch.object(fixture.os.path, "lexists", return_value=fault == "stale-marker"), \
                     mock.patch.object(fixture, "_volume_record", side_effect=[None, record if fault == "retained" else None]), \
                     mock.patch.object(fixture, "_validate_volume", side_effect=[record, {"id": "2"} if fault == "changed" else record]), \
                     mock.patch.object(fixture.subprocess, "run", side_effect=[SimpleNamespace(returncode=0), SimpleNamespace(returncode=1 if fault == "unmount" else 0)]) as run, \
                     mock.patch.object(fixture.subprocess, "Popen", side_effect=[child, post_child]) as popen, \
                     redirect_stdout(io.StringIO()) as output:
                    if fault == "reap":
                        with self.assertRaises(subprocess.TimeoutExpired):
                            fixture.run_stage(root, test_root, ["fixed"], marker, (11, 12),
                                              repository_command=["fixed-repository"])
                    else:
                        self.assertEqual(fixture.run_stage(root, test_root, ["fixed"], marker, (11, 12),
                                                          repository_command=["fixed-repository"]), 1)
                self.assertNotIn("_OK", output.getvalue())
                if fault in ("child", "reap", "stale-marker"):
                    marker.assert_not_called()
                if fault == "stale-marker":
                    run.assert_not_called()
                    popen.assert_not_called()
                else:
                    self.assertEqual(popen.call_args_list[0].args[0], ["fixed", "filesystem::"])
                    self.assertEqual(popen.call_args.kwargs["cwd"], Path(fixture.__file__).resolve().parent.parent)
                    self.assertEqual(popen.call_args.kwargs["env"]["WOBBEGONG_NATIVE_FILESYSTEM_ROOT"], str(root / "filesystem"))
                    self.assertFalse(popen.call_args.kwargs.get("start_new_session", False))
                if fault in ("changed", "reap"):
                    self.assertEqual(run.call_count, 1, "must not unmount a changed mount or live child")
            finally:
                temporary.cleanup()


class PostAnchorStageTests(unittest.TestCase):
    def setUp(self):
        # Every subprocess in this module is mocked; a missed boundary is fatal.
        for name in ("Popen", "run"):
            patcher = mock.patch.object(
                fixture.subprocess, name,
                side_effect=AssertionError("filesystem tests must not start processes"),
            )
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def publish(path, payload, shape="regular"):
        if shape == "missing":
            return
        if shape == "directory":
            path.mkdir(mode=0o700)
            return
        path.write_bytes(payload)
        path.chmod(0o644 if shape == "mode" else 0o600)
        if shape == "symlink":
            target = path.with_name("synthetic-marker-target")
            path.rename(target)
            path.symlink_to(target)
        elif shape == "hardlink":
            path.with_name("synthetic-marker-link").hardlink_to(path)

    @contextmanager
    def stage(self, *, endpoint_payload=ENDPOINT_MARKER, endpoint_code=0,
              post_payload=POST_MARKER, post_shape="regular", post_code=0):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            volume, test_root = root / "filesystem", root / "tests"
            volume.mkdir(mode=0o700)
            test_root.mkdir(mode=0o700)
            case = SimpleNamespace(
                root=root, volume=volume, test_root=test_root,
                endpoint_marker=test_root / "filesystem-complete.ready",
                post_marker=test_root / "post-anchor-filesystem-complete.ready",
                endpoint=mock.Mock(pid=71), post=mock.Mock(pid=72),
                events=[], commands=[], output=io.StringIO(), now=100.0,
                environment={"PATH": "synthetic-fixed-tooling"},
                endpoint_command=["fixed-endpoint", "--test-threads=1"],
                repository_command=["fixed-repository", "--test-threads=1"],
            )
            case.endpoint.poll.return_value = endpoint_code
            case.post.poll.return_value = post_code
            case.post.kill.side_effect = lambda: case.events.append("post-kill")

            def endpoint_wait(**_kwargs):
                case.events.append("endpoint-wait")
                self.assertFalse(os.path.lexists(case.endpoint_marker))
                if endpoint_payload is not None:
                    self.publish(case.endpoint_marker, endpoint_payload)
                return endpoint_code

            def post_wait(**_kwargs):
                case.events.append("post-wait")
                self.assertFalse(os.path.lexists(case.post_marker))
                self.publish(case.post_marker, post_payload, post_shape)
                return post_code

            case.endpoint.wait.side_effect = endpoint_wait
            case.post.wait.side_effect = post_wait

            def spawn(command, **kwargs):
                # Popen consumes env immediately; retain that observation even
                # if the helper reuses and then mutates its environment dict.
                case.commands.append((command[:], {**kwargs, "env": kwargs["env"].copy()}))
                index = len(case.commands) - 1
                case.events.append(("endpoint" if index == 0 else "post") + "-spawn")
                self.assertLess(index, 2, "only two fixed children may be dispatched")
                return (case.endpoint, case.post)[index]

            def mount_command(command, **_kwargs):
                case.events.append(command[0])
                return SimpleNamespace(returncode=0)

            def validate(*_args):
                case.events.append("validate-volume")
                return {"id": "42"}

            def read_marker(path, payload):
                case.events.append("endpoint-marker" if path == case.endpoint_marker else "post-marker")
                return runner._read_restart_request(path, payload)

            case.namespace = stack.enter_context(mock.patch.object(fixture, "_validate_namespace"))
            stack.enter_context(mock.patch.object(fixture, "_private_directory", return_value=True))
            case.volume_record = stack.enter_context(mock.patch.object(fixture, "_volume_record", return_value=None))
            case.validate = stack.enter_context(mock.patch.object(fixture, "_validate_volume", side_effect=validate))
            case.run = stack.enter_context(mock.patch.object(fixture.subprocess, "run", side_effect=mount_command))
            case.popen = stack.enter_context(mock.patch.object(fixture.subprocess, "Popen", side_effect=spawn))
            case.clock = mock.Mock(side_effect=lambda: case.now)
            stack.enter_context(mock.patch.object(fixture, "time", SimpleNamespace(monotonic=case.clock)))
            stack.enter_context(mock.patch.object(fixture.os, "environ", case.environment))
            stack.enter_context(redirect_stdout(case.output))
            case.read_marker = mock.Mock(side_effect=read_marker)
            case.invoke = lambda: fixture.run_stage(
                root, test_root, case.endpoint_command, case.read_marker, (11, 12),
                repository_command=case.repository_command,
            )
            yield case

    def assert_failure(self, case):
        self.assertEqual(case.invoke(), 1)
        self.assertEqual(case.output.getvalue(), "NATIVE_CUSTODY_FILESYSTEM_FAILED\n")

    def test_exact_fixed_pair_environment_marker_order_and_cleanup(self):
        self.assertEqual(fixture.POST_ANCHOR_TEST, POST_TEST)
        self.assertEqual(fixture.POST_ANCHOR_MARKER, POST_MARKER)
        with self.stage() as case:
            original_commands = (case.endpoint_command[:], case.repository_command[:])
            self.assertEqual(case.invoke(), 0)
            self.assertEqual(case.commands[0][0], [*original_commands[0], "filesystem::"])
            self.assertEqual(case.commands[1][0], [*original_commands[1], "--exact", POST_TEST])
            self.assertEqual((case.endpoint_command, case.repository_command), original_commands)
            first_env, second_env = (entry[1]["env"] for entry in case.commands)
            self.assertEqual(first_env, {**case.environment,
                "WOBBEGONG_RUN_NATIVE_FILESYSTEM_TEST": "1",
                "WOBBEGONG_NATIVE_FILESYSTEM_ROOT": str(case.volume)})
            self.assertEqual(second_env, {**case.environment, POST_FLAG: "1",
                "WOBBEGONG_NATIVE_FILESYSTEM_ROOT": str(case.volume)})
            for _, kwargs in case.commands:
                self.assertEqual(kwargs["cwd"], Path(fixture.__file__).resolve().parent.parent)
                for stream in ("stdin", "stdout", "stderr"):
                    self.assertEqual(kwargs[stream], subprocess.DEVNULL)
                self.assertFalse(kwargs.get("start_new_session", False))
                self.assertNotIn("process_group", kwargs)
                self.assertNotIn("pass_fds", kwargs)
            case.namespace.assert_called_once_with((11, 12))
            self.assertEqual(case.read_marker.call_args_list, [
                mock.call(case.endpoint_marker, ENDPOINT_MARKER),
                mock.call(case.post_marker, POST_MARKER),
            ])
            self.assertEqual(case.events, [
                "mount", "validate-volume", "endpoint-spawn", "endpoint-wait",
                "endpoint-marker", "post-spawn", "post-wait", "post-marker",
                "validate-volume", "umount",
            ])
            case.endpoint.kill.assert_not_called()
            case.post.kill.assert_not_called()
            self.assertEqual(case.output.getvalue(),
                "NATIVE_CUSTODY_POST_ANCHOR_OK\nNATIVE_CUSTODY_FILESYSTEM_OK\n")

    def test_repository_command_is_required_before_any_work(self):
        with self.stage() as case:
            with self.assertRaises(TypeError):
                fixture.run_stage(case.root, case.test_root, case.endpoint_command,
                                  case.read_marker, (11, 12))
            case.namespace.assert_not_called()
            case.run.assert_not_called()
            case.popen.assert_not_called()

    def test_post_marker_exact_version_count_and_file_shape_required_after_zero_exit(self):
        cases = [(payload, "regular") for payload in (
            b"post-anchor-filesystem-ok\n", b"post-anchor-filesystem-v0:6\n",
            b"post-anchor-filesystem-v2:6\n", b"post-anchor-filesystem-v1:5\n",
            b"post-anchor-filesystem-v1:7\n", ENDPOINT_MARKER,
            POST_MARKER[:-1], POST_MARKER + b"trailing",
            b"prefix" + POST_MARKER, b"", b"private-content\n",
        )]
        cases += [(POST_MARKER, shape) for shape in
                  ("missing", "mode", "directory", "symlink", "hardlink")]
        for payload, shape in cases:
            with self.subTest(payload=payload, shape=shape), self.stage(
                    post_payload=payload, post_shape=shape) as case:
                self.assert_failure(case)
                self.assertEqual(case.popen.call_count, 2)
                case.post.wait.assert_called_once_with(timeout=fixture.STAGE_TIMEOUT)
                self.assertEqual(case.read_marker.call_args_list, [
                    mock.call(case.endpoint_marker, ENDPOINT_MARKER),
                    mock.call(case.post_marker, POST_MARKER),
                ])
                self.assertEqual(case.events[-2:], ["validate-volume", "umount"])
                self.assertNotIn("private-content", case.output.getvalue())

    def test_exact_post_marker_cannot_override_failed_or_signalled_second_child(self):
        for code in (1, -9):
            with self.subTest(code=code), self.stage(post_code=code) as case:
                self.assert_failure(case)
                self.assertTrue(runner._read_restart_request(case.post_marker, POST_MARKER))
                case.read_marker.assert_called_once_with(case.endpoint_marker, ENDPOINT_MARKER)
                case.post.wait.assert_called_once_with(timeout=fixture.STAGE_TIMEOUT)
                self.assertEqual(case.popen.call_count, 2)
                self.assertEqual(case.events[-1], "umount")

    def test_either_stale_marker_refuses_before_mount_or_child_dispatch(self):
        for name, payload in (("endpoint_marker", ENDPOINT_MARKER), ("post_marker", POST_MARKER)):
            for shape in ("regular", "directory", "dangling"):
                with self.subTest(marker=name, shape=shape), self.stage() as case:
                    path = getattr(case, name)
                    if shape == "dangling":
                        path.symlink_to(case.test_root / "absent-marker")
                    else:
                        self.publish(path, payload, shape)
                    self.assert_failure(case)
                    case.run.assert_not_called()
                    case.validate.assert_not_called()
                    case.popen.assert_not_called()
                    case.read_marker.assert_not_called()
                    self.assertTrue(os.path.lexists(path), "stale caller-owned entry is not removed")

    def test_endpoint_failure_or_missing_evidence_never_dispatches_post_stage(self):
        for payload, code in ((ENDPOINT_MARKER, 7), (ENDPOINT_MARKER, -9),
                              (None, 0), (b"old-endpoint-evidence\n", 0)):
            with self.subTest(code=code, payload=payload), self.stage(
                    endpoint_payload=payload, endpoint_code=code) as case:
                self.assert_failure(case)
                self.assertEqual(case.popen.call_count, 1)
                case.post.wait.assert_not_called()
                case.post.kill.assert_not_called()
                self.assertFalse(case.post_marker.exists())
                if code:
                    case.read_marker.assert_not_called()
                else:
                    case.read_marker.assert_called_once_with(case.endpoint_marker, ENDPOINT_MARKER)

    def test_second_wait_uses_only_shared_remaining_deadline(self):
        with self.stage() as case:
            endpoint_wait = case.endpoint.wait.side_effect
            spawn = case.popen.side_effect

            def endpoint_completed(**kwargs):
                result = endpoint_wait(**kwargs)
                case.now = 273.0
                return result

            def delayed_spawn(command, **kwargs):
                child = spawn(command, **kwargs)
                if child is case.post:
                    case.now = 280.0
                return child

            case.endpoint.wait.side_effect = endpoint_completed
            case.popen.side_effect = delayed_spawn
            self.assertEqual(case.invoke(), 0)
            case.endpoint.wait.assert_called_once_with(timeout=300.0)
            case.post.wait.assert_called_once_with(timeout=120.0)

    def test_post_marker_published_by_first_child_refuses_second_dispatch(self):
        with self.stage() as case:
            endpoint_wait = case.endpoint.wait.side_effect

            def completed(**kwargs):
                result = endpoint_wait(**kwargs)
                self.publish(case.post_marker, POST_MARKER)
                return result

            case.endpoint.wait.side_effect = completed
            self.assert_failure(case)
            self.assertEqual(case.popen.call_count, 1)
            case.post.wait.assert_not_called()
            self.assertEqual(case.events[-1], "umount")
            self.assertTrue(case.post_marker.exists())

    def test_second_zero_exit_and_exact_marker_after_deadline_still_fail(self):
        with self.stage() as case:
            post_wait = case.post.wait.side_effect

            def late_completion(**kwargs):
                result = post_wait(**kwargs)
                case.now = 401.0
                return result

            case.post.wait.side_effect = late_completion
            self.assert_failure(case)
            self.assertEqual(case.popen.call_count, 2)
            self.assertTrue(runner._read_restart_request(case.post_marker, POST_MARKER))
            case.read_marker.assert_called_once_with(case.endpoint_marker, ENDPOINT_MARKER)
            self.assertEqual(case.events[-1], "umount")

    def test_exhausted_shared_deadline_never_starts_a_second_300_seconds(self):
        for now in (400.0, 401.0):
            with self.subTest(now=now), self.stage() as case:
                endpoint_wait = case.endpoint.wait.side_effect

                def completed(**kwargs):
                    result = endpoint_wait(**kwargs)
                    case.now = now
                    return result

                case.endpoint.wait.side_effect = completed
                self.assert_failure(case)
                self.assertEqual(case.popen.call_count, 1)
                case.post.wait.assert_not_called()
                self.assertFalse(case.post_marker.exists())
                self.assertEqual(case.events[-1], "umount")

    def test_second_timeout_kills_and_reaps_only_last_owned_child_before_unmount(self):
        with self.stage() as case:
            case.post.poll.return_value = None

            def wait(**kwargs):
                if kwargs["timeout"] == 5:
                    case.events.append("post-reap")
                    case.post.poll.return_value = -9
                    return -9
                case.events.append("post-timeout")
                raise subprocess.TimeoutExpired("synthetic-private-command", kwargs["timeout"])

            case.post.wait.side_effect = wait
            self.assert_failure(case)
            case.endpoint.kill.assert_not_called()
            case.endpoint.wait.assert_called_once_with(timeout=300.0)
            case.post.kill.assert_called_once_with()
            self.assertEqual(case.post.wait.call_args_list, [
                mock.call(timeout=300.0), mock.call(timeout=5)])
            self.assertEqual(case.events[-4:], [
                "post-kill", "post-reap", "validate-volume", "umount"])
            case.read_marker.assert_called_once_with(case.endpoint_marker, ENDPOINT_MARKER)

    def test_failed_second_reap_prevents_unmount_or_success(self):
        with self.stage() as case:
            case.post.poll.return_value = None
            case.post.wait.side_effect = subprocess.TimeoutExpired("synthetic-owned-child", 5)
            with self.assertRaises(subprocess.TimeoutExpired):
                case.invoke()
            case.post.kill.assert_called_once_with()
            case.endpoint.kill.assert_not_called()
            case.run.assert_called_once()
            self.assertNotIn("_OK", case.output.getvalue())
            self.assertEqual(case.validate.call_count, 1)

    def test_second_spawn_or_marker_reader_error_is_redacted_and_unmounts(self):
        for fault in ("spawn", "read-os", "read-value"):
            with self.subTest(fault=fault), self.stage() as case:
                if fault == "spawn":
                    spawn = case.popen.side_effect

                    def fail_second(command, **kwargs):
                        if command[0] == case.repository_command[0]:
                            raise OSError("synthetic-private-command")
                        return spawn(command, **kwargs)

                    case.popen.side_effect = fail_second
                else:
                    reader = case.read_marker.side_effect

                    def fail_post_read(path, payload):
                        if path == case.post_marker:
                            raise (OSError if fault == "read-os" else ValueError)("synthetic-private-content")
                        return reader(path, payload)

                    case.read_marker.side_effect = fail_post_read
                self.assert_failure(case)
                case.endpoint.kill.assert_not_called()
                case.post.kill.assert_not_called()
                self.assertEqual(case.events[-2:], ["validate-volume", "umount"])


if __name__ == "__main__":
    unittest.main()
