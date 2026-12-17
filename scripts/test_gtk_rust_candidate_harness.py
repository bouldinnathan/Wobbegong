from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import run_gtk_rust_candidate_tests as runner


TEST = "ui::tests::actual_synthetic_candidate_widgets_and_lock"
TRACE_TEST = "ui::tests::trace::frozen_v3_displayed_trace"
FIXTURE = Path("clients/linux-desktop-spike-fixture/fixture.v3.json")
FIXTURE_DIGEST = "c28646841cfd0a430bf1d5887a3ab9b028f5af6a6d4d399a485c1cdf2b9bea94"
PASSED = f"test {TEST} ... ok\n".encode()
SUMMARY = (
    b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
    b"4 filtered out; finished in 0.01s\n"
)
SUCCESS = b"running 1 test\n" + PASSED + b"\n" + SUMMARY
TRACE_SUCCESS = SUCCESS.replace(TEST.encode(), TRACE_TEST.encode())
EXITED_ZERO = SimpleNamespace(si_code=getattr(os, "CLD_EXITED", None), si_status=0)


@unittest.skipUnless(sys.platform == "linux", "Linux-only GTK candidate harness")
class GtkRustCandidateHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.uid = os.getuid()
        self.artifact = self.root / "target/debug/deps/wobbegong_gtk_rust_candidate-a01f"
        self.artifact.parent.mkdir(parents=True)
        self.artifact.write_bytes(b"synthetic artifact, never executed")
        self.artifact.chmod(0o700)
        self.fixture = self.root / FIXTURE
        self.fixture.parent.mkdir(parents=True)
        shutil.copyfile(runner.ROOT / FIXTURE, self.fixture)
        self.fixture_bytes = self.fixture.read_bytes()
        self.root_patch = mock.patch.object(runner, "ROOT", self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)

    def _artifact_record(self, path: Path | None = None, **overrides: object) -> bytes:
        record = {
            "reason": "compiler-artifact",
            "target": {"name": "wobbegong-gtk-rust-candidate"},
            "profile": {"test": True},
            "executable": str(self.artifact if path is None else path),
        }
        record.update(overrides)
        return json.dumps(record).encode() + b"\n"

    def test_build_command_is_exact_offline_no_run(self) -> None:
        self.assertEqual(runner.PACKAGE, "wobbegong-gtk-rust-candidate")
        self.assertEqual(runner.TEST, TEST)
        self.assertEqual(runner.TRACE_TEST, TRACE_TEST)
        self.assertEqual(runner.TESTS, (TEST, TRACE_TEST))
        self.assertEqual(runner._build_command(), [
            "cargo", "test", "--locked", "--offline", "-p",
            "wobbegong-gtk-rust-candidate", "--features", "synthetic-gui",
            "--no-run", "--message-format=json",
        ])

    def test_native_environment_is_exact_and_does_not_inherit_ambient_inputs(self) -> None:
        runtime = self.root / "runtime"
        ambient = {
            "DISPLAY": ":fixture-only",
            "WAYLAND_DISPLAY": "other-display",
            "LD_PRELOAD": "/fixture-only/preload",
            "LD_LIBRARY_PATH": "/fixture-only/libraries",
            "SSH_AUTH_SOCK": "/fixture-only/agent",
            "HOME": "/fixture-only/home",
            "DBUS_SESSION_BUS_ADDRESS": "fixture-only",
            "GSK_RENDERER": "gl",
        }
        with mock.patch.dict(os.environ, ambient, clear=True):
            environment = runner._test_environment(runtime)
        self.assertEqual(environment, {
            "PATH": "/usr/bin",
            "XDG_RUNTIME_DIR": str(runtime),
            "XDG_CONFIG_HOME": str(runtime / "config"),
            "XDG_CACHE_HOME": str(runtime / "cache"),
            "XDG_DATA_HOME": str(runtime / "data"),
            "WAYLAND_DISPLAY": "wayland-0",
            "GDK_BACKEND": "wayland",
            "GSK_RENDERER": "cairo",
            "GTK_A11Y": "none",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + str(runtime / "absent-bus"),
            "WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST": "1",
        })

    def test_artifact_selection_uses_one_matching_json_record(self) -> None:
        unrelated = (
            self._artifact_record(reason="compiler-message")
            + self._artifact_record(target={"name": "other-package"})
            + self._artifact_record(profile={"test": False})
            + self._artifact_record(executable=None)
        )
        self.assertEqual(runner._executable(
            b"   Compiling synthetic fixture\n" + unrelated + self._artifact_record()
        ), self.artifact)
        with self.assertRaises(runner.window.FixtureError):
            runner._executable(unrelated + str(self.artifact).encode())

    def test_artifact_selection_rejects_duplicate_matching_records(self) -> None:
        other = self.artifact.with_name("wobbegong_gtk_rust_candidate-b02f")
        other.write_bytes(b"second synthetic artifact")
        other.chmod(0o700)
        for path in (self.artifact, other):
            with self.subTest(path=path.name), self.assertRaises(runner.window.FixtureError):
                runner._executable(self._artifact_record() + self._artifact_record(path))

    def test_artifact_selection_rejects_wrong_location_and_name(self) -> None:
        paths = (
            Path("target/debug/deps") / self.artifact.name,
            self.root / self.artifact.name,
            self.root / "target/debug" / self.artifact.name,
            self.artifact.parent / ".." / "deps" / self.artifact.name,
            self.artifact.with_name("wobbegong_gtk_rust_candidate-ABC"),
            self.artifact.with_name("wobbegong_gtk_rust_candidate-"),
            self.artifact.with_name("wobbegong_gtk_rust_candidate-a01f.exe"),
            self.artifact.with_name("other_candidate-a01f"),
        )
        for path in paths:
            # A missing file must not accidentally stand in for the location
            # check. Supply otherwise valid metadata and require early refusal.
            with (self.subTest(path=str(path)),
                  mock.patch.object(Path, "lstat", return_value=self.artifact.stat()) as metadata):
                with self.assertRaises(runner.window.FixtureError):
                    runner._executable(self._artifact_record(path))
                metadata.assert_not_called()

    def test_artifact_selection_rejects_missing_directory_and_symlinks(self) -> None:
        missing = self.artifact.with_name("wobbegong_gtk_rust_candidate-b1")
        directory = self.artifact.with_name("wobbegong_gtk_rust_candidate-b2")
        directory.mkdir()
        link = self.artifact.with_name("wobbegong_gtk_rust_candidate-b3")
        link.symlink_to(self.artifact.name)
        dangling = self.artifact.with_name("wobbegong_gtk_rust_candidate-b4")
        dangling.symlink_to(missing.name)
        for path in (missing, directory, link, dangling):
            with self.subTest(path=path.name), self.assertRaises(runner.window.FixtureError):
                runner._executable(self._artifact_record(path))

    def test_artifact_selection_rejects_empty_or_non_executable_files(self) -> None:
        for content, mode in ((b"", 0o700), (b"x", 0o600), (b"x", 0o011)):
            with self.subTest(content=bool(content), mode=mode):
                self.artifact.write_bytes(content)
                self.artifact.chmod(mode)
                with self.assertRaises(runner.window.FixtureError):
                    runner._executable(self._artifact_record())

    def test_artifact_selection_rejects_parent_symlink_to_outside_build_tree(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        external_artifact = outside / self.artifact.name
        external_artifact.write_bytes(b"outside synthetic artifact, never executed")
        external_artifact.chmod(0o700)
        alias_root = self.root / "alias-root"
        build = alias_root / "target/debug"
        build.mkdir(parents=True)
        (build / "deps").symlink_to(outside, target_is_directory=True)
        with mock.patch.object(runner, "ROOT", alias_root):
            with self.assertRaises(runner.window.FixtureError):
                runner._executable(self._artifact_record(build / "deps" / self.artifact.name))

    def test_artifact_selection_checks_size_and_owner(self) -> None:
        info = self.artifact.lstat()
        for field, value in (("st_size", 128 * 1024 * 1024 + 1), ("st_uid", self.uid + 1)):
            changed = SimpleNamespace(st_size=info.st_size, st_uid=info.st_uid, st_mode=info.st_mode)
            setattr(changed, field, value)
            with self.subTest(field=field), mock.patch.object(Path, "lstat", return_value=changed):
                with self.assertRaises(runner.window.FixtureError):
                    runner._executable(self._artifact_record())
        # The exact upper artifact-size bound is inclusive; no large file is created.
        exact = SimpleNamespace(st_size=128 * 1024 * 1024, st_uid=self.uid,
                                st_mode=stat.S_IFREG | 0o700)
        with mock.patch.object(Path, "lstat", return_value=exact):
            self.assertEqual(runner._executable(self._artifact_record()), self.artifact)

    def test_artifact_selection_rejects_malformed_json_and_record_shapes(self) -> None:
        for output in (
            b"{not-json}\n", b"{\xff}\n",
            self._artifact_record(target=[]), self._artifact_record(target=None),
            self._artifact_record(profile=[]), self._artifact_record(profile=None),
            self._artifact_record(executable=42), self._artifact_record(executable={}),
            self._artifact_record(profile={"test": 1}),
            self._artifact_record() + b"{truncated",
        ):
            with self.subTest(output=output[:100]), self.assertRaises(runner.window.FixtureError):
                runner._executable(output)

    def test_artifact_output_is_bounded(self) -> None:
        with self.assertRaises(runner.window.FixtureError):
            runner._executable(b"x" * (runner.MAX_OUTPUT + 1))

    def test_execution_witness_accepts_one_exact_executed_test(self) -> None:
        for output in (SUCCESS, SUCCESS.replace(b"\n", b"\r\n"),
                       SUCCESS.replace(b" finished in 0.01s", b"")):
            with self.subTest(output=output):
                runner._execution_witness(output)

    def test_execution_witness_binds_each_fixed_case_and_rejects_unlisted_selectors(self) -> None:
        for test, output, wrong_output in (
            (TEST, SUCCESS, TRACE_SUCCESS), (TRACE_TEST, TRACE_SUCCESS, SUCCESS),
        ):
            with self.subTest(test=test):
                runner._execution_witness(output, test)
                for refused in (wrong_output, output + output,
                                output.replace(b" ... ok", b" ... ignored"),
                                output.replace(b" ... ok", b" ... FAILED"),
                                output.replace(b"1 passed", b"0 passed"),
                                output.rstrip(b"\n") + b" trailing result\n"):
                    with self.assertRaises(runner.window.FixtureError):
                        runner._execution_witness(refused, test)
        for test in ("", "ui::tests::unlisted", TEST + " ", TRACE_TEST + "\n"):
            with self.subTest(test=test), self.assertRaises(runner.window.FixtureError):
                runner._execution_witness(SUCCESS.replace(TEST.encode(), test.encode()), test)

    def test_fixture_digest_accepts_only_the_frozen_fixture_copy(self) -> None:
        self.assertEqual(runner.MAX_FIXTURE, 64 * 1024)
        self.assertEqual(runner.FIXTURE_SHA256, FIXTURE_DIGEST)
        self.assertEqual(runner.FIXTURE_ID, "org.wobbegong.linux-desktop-spike-fixture/v3")
        self.assertEqual(runner._fixture_digest(), FIXTURE_DIGEST)
        for content in (b"", b"{}", self.fixture_bytes + b"\n",
                        b" " + self.fixture_bytes[1:]):
            with self.subTest(size=len(content)):
                self.fixture.write_bytes(content)
                with self.assertRaises(runner.window.FixtureError):
                    runner._fixture_digest()

    def test_fixture_digest_refuses_missing_directory_and_symlink(self) -> None:
        self.fixture.unlink()
        with self.assertRaises(runner.window.FixtureError):
            runner._fixture_digest()
        self.fixture.mkdir()
        with self.assertRaises(runner.window.FixtureError):
            runner._fixture_digest()
        self.fixture.rmdir()
        target = self.root / "fixed-fixture-target.json"
        target.write_bytes(self.fixture_bytes)
        self.fixture.symlink_to(target)
        with self.assertRaises(runner.window.FixtureError):
            runner._fixture_digest()

    def test_fixture_digest_refuses_oversize_before_reading(self) -> None:
        self.fixture.write_bytes(b"x" * (runner.MAX_FIXTURE + 1))
        with mock.patch.object(runner.os, "read") as read:
            with self.assertRaises(runner.window.FixtureError):
                runner._fixture_digest()
            read.assert_not_called()

    def test_fixture_digest_refuses_parent_symlink_and_hardlink(self) -> None:
        alias_root = self.root / "alias-fixture-root"
        alias_root.mkdir()
        (alias_root / "clients").symlink_to(self.root / "clients", target_is_directory=True)
        with mock.patch.object(runner, "ROOT", alias_root):
            with self.assertRaises(runner.window.FixtureError):
                runner._fixture_digest()
        os.link(self.fixture, self.root / "fixture-hardlink.json")
        with self.assertRaises(runner.window.FixtureError):
            runner._fixture_digest()

    def test_fixture_digest_checks_descriptor_and_path_identity_after_read(self) -> None:
        before = self.fixture.stat()
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        for where in ("descriptor", "path"):
            for field in fields:
                changed = SimpleNamespace(**{name: getattr(before, name) for name in fields})
                setattr(changed, field, getattr(changed, field) + 1)
                if where == "descriptor":
                    patched = mock.patch.object(runner.os, "fstat", side_effect=(before, changed))
                else:
                    patched = mock.patch.object(Path, "lstat", return_value=changed)
                with self.subTest(where=where, field=field), patched:
                    with self.assertRaises(runner.window.FixtureError):
                        runner._fixture_digest()

    def test_fixture_digest_bounds_reads_uses_no_follow_and_closes_descriptor(self) -> None:
        actual_open = runner.os.open
        actual_read = runner.os.read
        actual_close = runner.os.close
        actual_fstat = runner.os.fstat
        for refused in (False, True):
            self.fixture.write_bytes(b"{}" if refused else self.fixture_bytes)
            with (self.subTest(refused=refused),
                  mock.patch.object(runner.os, "open", wraps=actual_open) as opened,
                  mock.patch.object(runner.os, "read", wraps=actual_read) as reads,
                  mock.patch.object(runner.os, "close", wraps=actual_close) as closed):
                if refused:
                    with self.assertRaises(runner.window.FixtureError):
                        runner._fixture_digest()
                else:
                    self.assertEqual(runner._fixture_digest(), FIXTURE_DIGEST)
            opened.assert_called_once()
            path, flags = opened.call_args.args
            self.assertEqual(path, self.fixture)
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            for flag in (os.O_CLOEXEC, os.O_NOFOLLOW, os.O_NONBLOCK):
                self.assertEqual(flags & flag, flag)
            self.assertLessEqual(sum(call.args[1] for call in reads.call_args_list),
                                 runner.MAX_FIXTURE + 1)
            self.assertTrue(all(0 < call.args[1] <= 16384 for call in reads.call_args_list))
            closed.assert_called_once()
            with self.assertRaises(OSError):
                actual_fstat(closed.call_args.args[0])

    def test_execution_witness_rejects_skipped_failed_zero_duplicate_or_trailing_results(self) -> None:
        for output in (
            b"", SUMMARY, PASSED,
            SUCCESS.replace(b" ... ok", b" ... ignored"),
            SUCCESS.replace(b" ... ok", b" ... FAILED"),
            SUCCESS.replace(TEST.encode(), b"ui::tests::different_test"),
            SUCCESS.replace(b"1 passed", b"0 passed"),
            SUCCESS.replace(b"0 failed", b"1 failed"),
            SUCCESS.replace(b"0 ignored", b"1 ignored"),
            SUCCESS.replace(b"0 measured", b"1 measured"),
            SUCCESS + PASSED, SUCCESS + SUMMARY, SUCCESS + SUCCESS,
            SUCCESS + b"test result: FAILED. 0 passed; 1 failed;\n",
            SUCCESS.rstrip(b"\n") + b" unexpected trailing result\n",
            SUCCESS.replace(b" ... ok\n", b" ... ok unexpected\n"),
            b"x" * (runner.MAX_OUTPUT + 1),
        ):
            with self.subTest(output=output[:160]), self.assertRaises(runner.window.FixtureError):
                runner._execution_witness(output)

    def _await_mocked(self, *, statuses=(EXITED_ZERO,), now=10.0,
                      compositor_status=None, size=0):
        child = mock.Mock(name="owned-test")
        compositor = mock.Mock(name="owned-compositor")
        observations = iter(statuses)

        def observe(process):
            if process is compositor:
                return compositor_status
            self.assertIs(process, child)
            return next(observations)

        with (tempfile.TemporaryFile() as output,
              mock.patch.object(runner.window, "_observe", side_effect=observe),
              mock.patch.object(runner.os, "fstat", return_value=SimpleNamespace(st_size=size)),
              mock.patch.object(runner.time, "monotonic", return_value=now),
              mock.patch.object(runner.time, "sleep") as sleep):
            runner._await(child, output, 20.0, compositor)
        child.wait.assert_not_called()
        child.poll.assert_not_called()
        return sleep

    def test_await_observes_without_reaping_and_accepts_exact_output_cap(self) -> None:
        sleep = self._await_mocked(statuses=(None, EXITED_ZERO), size=runner.MAX_OUTPUT)
        sleep.assert_called_once_with(.02)

    def test_await_rejects_deadline_in_pending_and_completed_paths(self) -> None:
        for statuses in ((None,), (EXITED_ZERO,)):
            for now in (20.0, 21.0):
                with self.subTest(statuses=statuses, now=now):
                    with self.assertRaises(runner.window.FixtureError):
                        self._await_mocked(statuses=statuses, now=now)

    def test_await_rejects_output_cap_in_pending_and_completed_paths(self) -> None:
        for statuses in ((None,), (EXITED_ZERO,)):
            with self.subTest(statuses=statuses), self.assertRaises(runner.window.FixtureError):
                self._await_mocked(statuses=statuses, size=runner.MAX_OUTPUT + 1)

    def test_await_rejects_compositor_loss_in_pending_and_completed_paths(self) -> None:
        for statuses in ((None,), (EXITED_ZERO,)):
            with self.subTest(statuses=statuses), self.assertRaises(runner.window.FixtureError):
                self._await_mocked(statuses=statuses, compositor_status=EXITED_ZERO)

    def test_await_rejects_failed_and_signalled_children(self) -> None:
        for status in (SimpleNamespace(si_code=os.CLD_EXITED, si_status=1),
                       SimpleNamespace(si_code=os.CLD_KILLED, si_status=9)):
            with self.subTest(status=status), self.assertRaises(runner.window.FixtureError):
                self._await_mocked(statuses=(status,))

    def _run_mocked(self, *, build_output=None, native_output=SUCCESS, trace_output=TRACE_SUCCESS,
                    build_status=0, native_status=0, trace_status=0, spawn_failure=None,
                    ready_failure=False, cleanup_failures=(), cleanup_once=None,
                    fixture_change=None):
        scratch = self.root / f"scratch-{len(list(self.root.glob('scratch-*')))}"
        scratch.mkdir()
        self.fixture.write_bytes(self.fixture_bytes)
        if fixture_change == "before-build":
            self.fixture.write_bytes(self.fixture_bytes + b"\n")
        processes = []
        calls = []
        stopped = []
        roles = ("build", "compositor", "native", "trace")
        self.run_events = []
        self.await_calls = []
        self.native_buffers = []
        actual_executable = runner._executable
        actual_fixture_digest = runner._fixture_digest
        actual_await = runner._await

        def executable(output):
            # Keep real artifact metadata validation in root-run CI. Only the
            # run() non-root precondition uses a synthetic non-root identity.
            with mock.patch.object(runner.os, "getuid", return_value=self.uid):
                return actual_executable(output)

        def fixture_digest():
            self.run_events.append("fixture-digest")
            with mock.patch.object(runner.os, "getuid", return_value=self.uid):
                return actual_fixture_digest()

        def await_child(child, output, deadline, compositor=None):
            self.await_calls.append((child.role, deadline,
                                     None if compositor is None else compositor.role))
            return actual_await(child, output, deadline, compositor)

        def popen(command, **options):
            role = roles[len(processes)]
            if role == spawn_failure:
                raise OSError("synthetic owned-child spawn refusal")
            child = SimpleNamespace(role=role)
            self.run_events.append("spawn-" + role)
            processes.append(child)
            calls.append((command, options))
            if role == "build":
                options["stdout"].write(self._artifact_record() if build_output is None else build_output)
                options["stdout"].flush()
                if fixture_change == "during-build":
                    self.fixture.write_bytes(self.fixture_bytes + b"\n")
            elif role in ("native", "trace"):
                self.native_buffers.append((role, options["stdout"].tell(),
                                            os.fstat(options["stdout"].fileno()).st_size))
                options["stdout"].write(native_output if role == "native" else trace_output)
                options["stdout"].flush()
            return child

        def observe(child):
            if child.role == "compositor":
                return None
            statuses = {"build": build_status, "native": native_status, "trace": trace_status}
            return SimpleNamespace(si_code=os.CLD_EXITED, si_status=statuses[child.role])

        def stop(child):
            role = None if child is None else child.role
            stopped.append(role)
            self.run_events.append("stop-" + str(role))
            if role in cleanup_failures or (
                cleanup_once is not None and role == cleanup_once and stopped.count(role) == 1
            ):
                raise RuntimeError("synthetic owned-child cleanup refusal")

        result = None
        error = None
        ambient = {"PATH": "/fixture-only/build-tools", "DISPLAY": ":fixture-only",
                   "LD_PRELOAD": "/fixture-only/preload", "CARGO_TARGET_DIR": "/wrong",
                   "CARGO_INCREMENTAL": "1", "CARGO_PROFILE_DEV_DEBUG": "2",
                   "CARGO_PROFILE_TEST_DEBUG": "2"}
        with (
            mock.patch.dict(runner.os.environ, ambient, clear=True),
            mock.patch.object(runner.sys, "platform", "linux"),
            mock.patch.object(runner.os, "getuid", return_value=self.uid or 1000),
            mock.patch.object(runner.tempfile, "mkdtemp", return_value=str(scratch)),
            mock.patch.object(runner.subprocess, "Popen", side_effect=popen),
            mock.patch.object(runner, "_executable", side_effect=executable),
            mock.patch.object(runner, "_fixture_digest", side_effect=fixture_digest),
            mock.patch.object(runner, "_await", side_effect=await_child),
            mock.patch.object(runner.window, "_commands", return_value=(
                ["/fixture-only/weston", "--backend=headless"], {"PATH": "/usr/bin"})),
            mock.patch.object(runner.window, "_ready",
                              side_effect=runner.window.FixtureError() if ready_failure else None),
            mock.patch.object(runner.window, "_observe", side_effect=observe),
            mock.patch.object(runner.window, "_stop", side_effect=stop),
            mock.patch.object(runner.time, "monotonic", return_value=10.0),
            mock.patch.object(runner.time, "sleep"),
        ):
            try:
                result = runner.run(self.root / "weston")
            except runner.window.FixtureError as caught:
                error = caught
        return result, error, calls, stopped, scratch

    def test_run_uses_exact_commands_environment_and_closes_all_owned_children(self) -> None:
        result, error, calls, stopped, scratch = self._run_mocked()
        self.assertIsNone(error)
        self.assertEqual(result, {
            "schema": "wobbegong.gtk-rust-candidate-test.v1", "passed": True,
            "display": "owned-headless-wayland", "synthetic_only": True,
            "accessibility_tested": False, "production_enabled": False,
            "functional_trace": {
                "fixture_id": "org.wobbegong.linux-desktop-spike-fixture/v3",
                "fixture_sha256": FIXTURE_DIGEST,
                "steps": 36,
            },
        })
        self.assertEqual(stopped, ["native", "trace", None, "compositor", "build"])
        self.assertEqual(self.run_events, [
            "fixture-digest", "spawn-build", "fixture-digest", "spawn-compositor",
            "spawn-native", "stop-native", "spawn-trace", "stop-trace", "stop-None",
            "stop-compositor", "stop-build",
        ])
        self.assertEqual(self.await_calls, [("build", 310.0, None),
                                           ("native", 40.0, "compositor"),
                                           ("trace", 40.0, "compositor")])
        self.assertEqual(self.native_buffers, [("native", 0, 0), ("trace", 0, 0)])
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0][0], runner._build_command())
        self.assertEqual(calls[0][1]["cwd"], self.root)
        environment = calls[0][1]["env"]
        self.assertEqual(environment["PATH"], "/fixture-only/build-tools")
        self.assertEqual(environment["CARGO_TARGET_DIR"], str(self.root / "target"))
        for key in ("CARGO_INCREMENTAL", "CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_TEST_DEBUG"):
            self.assertEqual(environment[key], "0")
        for index, test in ((2, TEST), (3, TRACE_TEST)):
            self.assertEqual(calls[index][0], [str(self.artifact), "--ignored", "--exact",
                                             test, "--test-threads=1"])
            self.assertEqual(calls[index][1]["cwd"], scratch / "runtime")
            self.assertEqual(calls[index][1]["env"], runner._test_environment(scratch / "runtime"))
            self.assertIs(calls[index][1]["stderr"], subprocess.STDOUT)
            self.assertTrue(calls[index][1]["stdout"].closed)
        self.assertEqual(stat.S_IMODE((scratch / "runtime").stat().st_mode), 0o700)
        for _command, options in calls:
            self.assertIs(options["stdin"], subprocess.DEVNULL)
            self.assertTrue(options["close_fds"])
            self.assertTrue(options["start_new_session"])
        self.assertIs(calls[0][1]["stderr"], subprocess.STDOUT)
        self.assertTrue(calls[0][1]["stdout"].closed)

    def test_run_attempts_every_cleanup_after_each_owned_cleanup_failure(self) -> None:
        for failures in (("native",), ("trace",), ("compositor",), ("build",),
                         ("native", "compositor", "build")):
            with self.subTest(failures=failures):
                result, error, calls, stopped, _scratch = self._run_mocked(cleanup_failures=failures)
                self.assertIsNone(result)
                self.assertIsInstance(error, runner.window.FixtureError)
                if "native" in failures:
                    self.assertEqual(len(calls), 3, "first cleanup refusal must prevent trace spawn")
                    self.assertEqual(stopped, ["native", "native", "compositor", "build"])
                elif "trace" in failures:
                    self.assertEqual(stopped, ["native", "trace", "trace", "compositor", "build"])
                else:
                    self.assertEqual(stopped, ["native", "trace", None, "compositor", "build"])

    def test_run_first_cleanup_failure_stays_fatal_even_when_final_retry_succeeds(self) -> None:
        result, error, calls, stopped, _scratch = self._run_mocked(cleanup_once="native")
        self.assertIsNone(result)
        self.assertIsInstance(error, runner.window.FixtureError)
        self.assertEqual(len(calls), 3)
        self.assertEqual(stopped, ["native", "native", "compositor", "build"])

    def test_run_requires_fixture_digest_before_build_and_after_build(self) -> None:
        for phase, count in (("before-build", 0), ("during-build", 1)):
            with self.subTest(phase=phase):
                result, error, calls, stopped, _scratch = self._run_mocked(fixture_change=phase)
                self.assertIsNone(result)
                self.assertIsInstance(error, runner.window.FixtureError)
                self.assertEqual(len(calls), count)
                self.assertNotIn("spawn-compositor", self.run_events)
                if phase == "before-build":
                    self.assertEqual(self.run_events.count("fixture-digest"), 1)
                else:
                    self.assertEqual(self.run_events.count("fixture-digest"), 2)
                    self.assertEqual(stopped, [None, None, "build"])

    def test_run_refuses_partial_or_failed_build_before_native_startup(self) -> None:
        for options in ({"build_status": 1}, {"build_output": b""},
                        {"build_output": b"{incomplete"},
                        {"build_output": self._artifact_record() * 2}):
            with self.subTest(options=options):
                result, error, calls, stopped, _scratch = self._run_mocked(**options)
                self.assertIsNone(result)
                self.assertIsInstance(error, runner.window.FixtureError)
                self.assertEqual(len(calls), 1)
                self.assertEqual(stopped, [None, None, "build"])

    def test_run_refuses_native_failure_or_missing_execution_despite_exit_zero(self) -> None:
        for options in ({"native_status": 1}, {"native_output": b""},
                        {"native_output": SUMMARY},
                        {"native_output": SUCCESS.replace(b" ... ok", b" ... ignored")}):
            with self.subTest(options=options):
                result, error, calls, stopped, _scratch = self._run_mocked(**options)
                self.assertIsNone(result)
                self.assertIsInstance(error, runner.window.FixtureError)
                self.assertEqual(len(calls), 3)
                self.assertEqual(stopped, ["native", "compositor", "build"])

    def test_run_requires_independent_successful_exact_trace_execution(self) -> None:
        for options in ({"trace_status": 1}, {"trace_output": b""},
                        {"trace_output": SUMMARY}, {"trace_output": SUCCESS},
                        {"trace_output": TRACE_SUCCESS + TRACE_SUCCESS},
                        {"trace_output": TRACE_SUCCESS.replace(b" ... ok", b" ... ignored")}):
            with self.subTest(options=options):
                result, error, calls, stopped, _scratch = self._run_mocked(**options)
                self.assertIsNone(result)
                self.assertIsInstance(error, runner.window.FixtureError)
                self.assertEqual(len(calls), 4)
                self.assertEqual(stopped, ["native", "trace", "compositor", "build"])
                self.assertEqual(self.native_buffers, [("native", 0, 0), ("trace", 0, 0)])

    def test_run_cleans_up_every_successful_spawn_after_later_spawn_refusal(self) -> None:
        for role, count, stopped_expected in (
            ("build", 0, [None, None, None]),
            ("compositor", 1, [None, None, "build"]),
            ("native", 2, [None, "compositor", "build"]),
            ("trace", 3, ["native", None, "compositor", "build"]),
        ):
            with self.subTest(role=role):
                result, error, calls, stopped, _scratch = self._run_mocked(spawn_failure=role)
                self.assertIsNone(result)
                self.assertIsInstance(error, runner.window.FixtureError)
                self.assertEqual(len(calls), count)
                self.assertEqual(stopped, stopped_expected)

    def test_run_compositor_readiness_failure_cannot_start_native_test(self) -> None:
        result, error, calls, stopped, _scratch = self._run_mocked(ready_failure=True)
        self.assertIsNone(result)
        self.assertIsInstance(error, runner.window.FixtureError)
        self.assertEqual(len(calls), 2)
        self.assertEqual(stopped, [None, "compositor", "build"])


if __name__ == "__main__":
    unittest.main()
