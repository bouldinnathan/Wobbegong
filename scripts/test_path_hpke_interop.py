"""Bounded runner tests; native HPKE execution requires an explicit opt-in."""

from __future__ import annotations

import builtins
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from scripts import run_path_hpke_interop as interop


HEADER = b"wobbegong-path-hpke-interop-v1\npublic-test-data-only\n"
SUMMARY = (b"test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; "
           b"0 filtered out; finished in 0.01s\n")
FIXED_MARKER = b"wobbegong-path-hpke-interop-v1:3:1021\n"
FIXED_KAT = b"hpke-rfc9180-a1.1-v1:2\n"
LINUX_COMMANDS = sys.platform == "linux" and hasattr(os, "WNOWAIT")


class FileAndEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wobbegong-hpke-unit.")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name)

    def test_regular_file_exact_bound_and_over_bound(self):
        path = self.private / "public-fixture"
        path.write_bytes(b"fixed-public-data")
        self.assertEqual(interop._read_regular(path, 17), b"fixed-public-data")
        for bound in (0, 16):
            with self.subTest(bound=bound), self.assertRaises(interop.InteropRefused):
                interop._read_regular(path, bound)

    def test_empty_missing_directory_and_symlink_refuse(self):
        empty = self.private / "empty"
        empty.write_bytes(b"")
        target = self.private / "target"
        target.write_bytes(b"public")
        link = self.private / "link"
        link.symlink_to(target)
        dangling = self.private / "dangling"
        dangling.symlink_to(self.private / "missing")
        for path in (empty, self.private / "missing", self.private, link, dangling):
            with self.subTest(path=path.name), self.assertRaises((interop.InteropRefused, OSError)):
                interop._read_regular(path, 128)
        self.assertEqual(target.read_bytes(), b"public")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO admission test")
    def test_fifo_is_opened_nonblocking_and_refused(self):
        path = self.private / "owned-fifo"
        os.mkfifo(path, 0o600)
        with mock.patch.object(interop.os, "open", wraps=os.open) as opened:
            with self.assertRaises(interop.InteropRefused):
                interop._read_regular(path, 32)
        self.assertEqual(opened.call_args.args[1] & (os.O_NOFOLLOW | os.O_NONBLOCK),
                         os.O_NOFOLLOW | os.O_NONBLOCK)

    def test_metadata_change_during_read_refuses(self):
        path = self.private / "changing-fixture"
        path.write_bytes(b"public")
        actual_stat = path.stat()
        changed = mock.Mock(st_size=actual_stat.st_size,
                            st_mtime_ns=actual_stat.st_mtime_ns + 1,
                            st_ctime_ns=actual_stat.st_ctime_ns)
        with mock.patch.object(interop.os, "fstat", side_effect=[actual_stat, changed]):
            with self.assertRaises(interop.InteropRefused):
                interop._read_regular(path, 32)

    def test_environment_retains_only_fixed_toolchain_inputs(self):
        ambient = {
            "PATH": "/fixed/bin", "HOME": "/fixed/home", "CARGO_HOME": "/fixed/cargo",
            "RUSTUP_HOME": "/fixed/rustup", "LD_PRELOAD": "untrusted.so",
            "CARGO_TARGET_DIR": "/fixed/build",
            "PYTHONPATH": "/untrusted", "OPENSSL_CONF": "/untrusted/config",
            "OPENSSL_MODULES": "/untrusted/modules", "RUSTFLAGS": "untrusted",
            "CARGO_NET_OFFLINE": "false", "WOBBEGONG_HPKE_INTEROP_DRIVER": "/untrusted",
            "WOBBEGONG_RUN_HPKE_INTEROP_TESTS": "1", "SECRET_TEST_SENTINEL": "never-echo",
        }
        with mock.patch.dict(os.environ, ambient, clear=True):
            environment = interop._environment()
        self.assertEqual(environment, {
            "PATH": "/fixed/bin", "HOME": "/fixed/home", "CARGO_HOME": "/fixed/cargo",
            "RUSTUP_HOME": "/fixed/rustup", "LANG": "C", "LC_ALL": "C",
            "CARGO_TARGET_DIR": "/fixed/build",
            "CARGO_TERM_COLOR": "never", "CARGO_NET_OFFLINE": "true",
            "OPENSSL_CONF": "/dev/null",
        })

    def test_missing_backend_and_wrong_platform_are_not_passing_skips(self):
        with mock.patch.object(interop.sys, "platform", "win32"), \
                mock.patch.object(interop.shutil, "which") as lookup:
            with self.assertRaises(interop.BackendUnavailable) as error:
                interop._tools()
            lookup.assert_not_called()
        self.assertEqual(str(error.exception), "native HPKE backend unavailable")
        for tools in ((None, "/fixed/cargo"), ("/fixed/cc", None), (None, None)):
            with self.subTest(tools=tools), mock.patch.object(interop.sys, "platform", "linux"), \
                    mock.patch.object(interop.shutil, "which", side_effect=tools):
                with self.assertRaises(interop.BackendUnavailable):
                    interop._tools()

    def test_tool_lookup_uses_only_fixed_names_and_resolves_paths(self):
        paths = [self.private / name for name in ("cc", "cargo")]
        for path in paths:
            path.write_bytes(b"nonexecuted-tool-fixture")
        with mock.patch.object(interop.sys, "platform", "linux"), \
                mock.patch.object(interop.shutil, "which", side_effect=map(str, paths)) as lookup:
            self.assertEqual(interop._tools(), tuple(str(path.resolve()) for path in paths))
        self.assertEqual(lookup.call_args_list, [mock.call("cc"), mock.call("cargo")])

    def test_import_does_not_import_optional_crypto_or_launch_commands(self):
        original_import = builtins.__import__
        def guarded_import(name, *args, **kwargs):
            if name.split(".")[0] in {"cryptography", "OpenSSL", "nacl"}:
                raise AssertionError("runner import must not load an optional crypto backend")
            return original_import(name, *args, **kwargs)
        with mock.patch.object(builtins, "__import__", side_effect=guarded_import), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no import-time child")):
            module = runpy.run_path(str(Path(interop.__file__)), run_name="hpke_import_test")
        self.assertEqual(module["MARKER"], FIXED_MARKER)

    def test_result_and_errors_do_not_repr_public_input(self):
        self.assertEqual(repr(interop.CommandResult(7, b"DO-NOT-ECHO-PUBLIC-FIXTURE")),
                         "CommandResult(returncode=7)")
        self.assertEqual(str(interop.InteropRefused()), "HPKE interoperability refused")

    def test_published_fixture_structure_is_three_fixed_cases_without_crypto(self):
        # These are wire/text shape checks, not an authentication claim.
        fixture = interop._read_regular(interop.FIXTURE, interop.MAX_FIXTURE)
        self.assertTrue(fixture.startswith(HEADER))
        self.assertEqual(fixture.count(b"\n"), 5)
        self.assertNotIn(b"\r", fixture)
        for case, line in enumerate(fixture.splitlines()[2:]):
            fields = line.split(b" ")
            self.assertEqual(len(fields), 4)
            self.assertEqual(fields[0], f"case{case}".encode("ascii"))
            info, aad, frame = [bytes.fromhex(field.decode("ascii")) for field in fields[1:]]
            for raw, encoded in zip((info, aad, frame), fields[1:]):
                self.assertEqual(raw.hex().encode("ascii"), encoded)
            self.assertEqual((len(info), len(aad)), (90, 109))
            self.assertEqual(len(frame), (55, 312, 65478)[case])
            self.assertTrue(frame.startswith(bytes.fromhex(
                ("a20017015831", "a2001701590131", "a200170159ffbf")[case])))


class RunnerAdmissionTests(unittest.TestCase):
    """Mocked tool outputs test control flow, not HPKE authentication."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wobbegong-hpke-run-unit.")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name)
        self.source = self.private / "fixture.c"
        self.source.write_bytes(b"/* nonexecuted synthetic runner fixture */\n")
        self.fixture = self.private / "fixture.txt"
        self.fixture_bytes = HEADER + b"case0 mock\ncase1 mock\ncase2 mock\n"
        self.fixture.write_bytes(self.fixture_bytes)
        self.calls = []
        self.kat = interop.CommandResult(0, FIXED_KAT)
        self.vectors = interop.CommandResult(0, self.fixture_bytes)
        self.tested = interop.CommandResult(0, FIXED_MARKER + SUMMARY)
        self.compile_code = 0
        self.after_test = lambda: None
        for target, value in (("C_SOURCE", self.source), ("FIXTURE", self.fixture)):
            patcher = mock.patch.object(interop, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.tools = mock.patch.object(interop, "_tools", return_value=("/fixed/cc", "/fixed/cargo"))
        self.tools_mock = self.tools.start()
        self.addCleanup(self.tools.stop)
        self.commands = mock.patch.object(interop, "_command", side_effect=self.command)
        self.commands_mock = self.commands.start()
        self.addCleanup(self.commands.stop)

    def command(self, args, **kwargs):
        # Record an environment copy: run() intentionally augments its own map later.
        self.calls.append((list(args), {**kwargs, "env": dict(kwargs["env"])}))
        if args[0] == "/fixed/cc":
            Path(args[args.index("-o") + 1]).write_bytes(b"nonexecuted-synthetic-driver")
            return interop.CommandResult(self.compile_code, b"synthetic compiler output")
        if args[-1] == "known-answer":
            return self.kat
        if args[-1] == "vectors":
            return self.vectors
        self.after_test()
        return self.tested

    def test_fixed_commands_cwd_stage_flag_and_closed_report(self):
        with mock.patch.dict(os.environ, {"WOBBEGONG_HPKE_INTEROP_DRIVER": "/untrusted"}):
            report = interop.run()
        self.assertEqual(len(self.calls), 4)
        compile_args, compile_options = self.calls[0]
        build_root = compile_options["cwd"]
        driver = build_root / "path-hpke-openssl"
        self.assertEqual(compile_args, ["/fixed/cc", "-std=c11", "-O2", "-Wall", "-Wextra",
                                       "-Wpedantic", "-Werror", str(build_root / "path_hpke_openssl.c"),
                                       "-o", str(driver), "-lcrypto"])
        self.assertFalse(build_root.exists(), "owned temporary build must be removed")
        for index, mode in ((1, "known-answer"), (2, "vectors")):
            self.assertEqual(self.calls[index][0], [str(driver), mode])
            self.assertEqual(self.calls[index][1]["cwd"], build_root)
            self.assertEqual(self.calls[index][1]["timeout"], 30)
        self.assertEqual(self.calls[3][0], ["/fixed/cargo", "test", "--locked", "--offline", "-p",
                         "wobbegong-secure-endpoint", "--features", "integration-evidence", "--lib",
                         "integration_evidence::hpke_interop::", "--", "--include-ignored",
                         "--nocapture", "--test-threads=1"])
        self.assertEqual(self.calls[3][1]["cwd"], interop.ROOT)
        self.assertEqual(self.calls[3][1]["timeout"], 600)
        for _, options in self.calls[:3]:
            self.assertNotIn("WOBBEGONG_HPKE_INTEROP_DRIVER", options["env"])
        self.assertEqual(self.calls[3][1]["env"]["WOBBEGONG_HPKE_INTEROP_DRIVER"], str(driver))
        self.assertEqual(report, {
            "status": "passed", "rfc_encryption_sequences": 2, "payload_cases": 3,
            "rust_tests": 4, "negative_opens_per_implementation": 1021,
            "fixture_sha256": hashlib.sha256(self.fixture_bytes).hexdigest(),
            "source_sha256": hashlib.sha256(self.source.read_bytes()).hexdigest(),
            "driver_sha256": hashlib.sha256(b"nonexecuted-synthetic-driver").hexdigest(),
            "production_enabled": False, "qualified_review": False,
        })

    def test_bad_fixture_header_lines_cr_or_size_refuses_before_tools(self):
        mutations = [self.fixture_bytes.replace(b"public-test-data-only", b"not-public-test-data"),
                     self.fixture_bytes.replace(b"interop-v1", b"interop-v2"),
                     self.fixture_bytes[:-1], self.fixture_bytes + b"extra\n",
                     self.fixture_bytes.replace(b"\n", b"\r\n"), b"x" * (interop.MAX_FIXTURE + 1)]
        for index, data in enumerate(mutations):
            with self.subTest(index=index):
                self.fixture.write_bytes(data)
                with self.assertRaises(interop.InteropRefused):
                    interop.run()
        self.tools_mock.assert_not_called()
        self.commands_mock.assert_not_called()

    def test_nonzero_compile_is_backend_unavailable_and_cleans(self):
        self.compile_code = 1
        with self.assertRaises(interop.BackendUnavailable):
            interop.run()
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(self.calls[0][1]["cwd"].exists())

    def test_kat_requires_exact_marker_and_zero_exit(self):
        for result in (interop.CommandResult(1, FIXED_KAT), interop.CommandResult(0, b""),
                       interop.CommandResult(0, FIXED_KAT * 2),
                       interop.CommandResult(0, FIXED_KAT.rstrip(b"\n")),
                       interop.CommandResult(0, b"prefix" + FIXED_KAT)):
            with self.subTest(result=result):
                self.calls.clear()
                self.kat = result
                with self.assertRaises(interop.InteropRefused):
                    interop.run()
                self.assertEqual(len(self.calls), 2)
                self.assertFalse(self.calls[0][1]["cwd"].exists())

    def test_vectors_require_exact_published_bytes_and_zero_exit(self):
        for result in (interop.CommandResult(1, self.fixture_bytes),
                       interop.CommandResult(0, self.fixture_bytes[:-1]),
                       interop.CommandResult(0, self.fixture_bytes + b"\n"),
                       interop.CommandResult(0, self.fixture_bytes.replace(b"case1", b"case2"))):
            with self.subTest(result=result):
                self.calls.clear()
                self.vectors = result
                with self.assertRaises(interop.InteropRefused):
                    interop.run()
                self.assertEqual(len(self.calls), 3)

    def test_rust_exit_marker_and_summary_all_required(self):
        candidates = [interop.CommandResult(1, FIXED_MARKER + SUMMARY)]
        candidates.extend(interop.CommandResult(0, output) for output in (
            SUMMARY, FIXED_MARKER, FIXED_MARKER * 2 + SUMMARY,
            FIXED_MARKER.replace(b":1021", b":1020") + SUMMARY,
            FIXED_MARKER.replace(b"-v1:", b"-v2:") + SUMMARY,
            FIXED_MARKER.rstrip(b"\n") + SUMMARY,
            FIXED_MARKER + SUMMARY.replace(b"4 passed", b"3 passed"),
            FIXED_MARKER + SUMMARY.replace(b"0 ignored", b"1 ignored"),
            b"untrusted-prefix" + FIXED_MARKER + SUMMARY,
            FIXED_MARKER.rstrip(b"\n") + b"-untrusted-suffix\n" + SUMMARY,
            FIXED_MARKER + b"untrusted-prefix" + SUMMARY,
            FIXED_MARKER + SUMMARY * 2,
            FIXED_MARKER + SUMMARY.rstrip(b"\n") + b"-untrusted-suffix\n",
        ))
        for result in candidates:
            with self.subTest(output=result.output[:75], code=result.returncode):
                self.tested = result
                with self.assertRaises(interop.InteropRefused):
                    interop.run()
                self.assertFalse(Path(self.calls[-1][1]["env"]["WOBBEGONG_HPKE_INTEROP_DRIVER"]).exists())

    def test_source_fixture_or_driver_change_after_execution_refuses(self):
        for target in ("source", "fixture", "driver"):
            with self.subTest(target=target):
                self.source.write_bytes(b"/* nonexecuted synthetic runner fixture */\n")
                self.fixture.write_bytes(self.fixture_bytes)
                def mutate():
                    path = {"source": self.source, "fixture": self.fixture,
                            "driver": Path(self.calls[-1][1]["env"]["WOBBEGONG_HPKE_INTEROP_DRIVER"])}[target]
                    path.write_bytes(path.read_bytes() + b"changed")
                self.after_test = mutate
                with self.assertRaises(interop.InteropRefused):
                    interop.run()


class CliTests(unittest.TestCase):
    def invoke(self, args, *, result=None, error=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(interop, "run", return_value=result, side_effect=error) as run, \
                redirect_stdout(stdout), redirect_stderr(stderr):
            code = interop.main(args)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(stdout.getvalue().count("\n"), 1)
        return code, json.loads(stdout.getvalue()), run

    def test_only_empty_or_offline_args_dispatch(self):
        report = {"status": "passed", "production_enabled": False, "qualified_review": False}
        for args in ([], ["--offline"]):
            code, result, run = self.invoke(args, result=report)
            self.assertEqual((code, result), (0, report))
            run.assert_called_once_with()
        for args in (["--help"], ["--offline", "--offline"], ["--driver", "NEVER-ECHO"],
                     ["--online"], ["NEVER-ECHO"]):
            code, result, run = self.invoke(args)
            self.assertEqual((code, result), (2, {"status": "InteropRefused", "production_enabled": False}))
            run.assert_not_called()

    def test_backend_unavailable_and_failures_have_fixed_content_free_codes(self):
        failures = [interop.InteropRefused(), OSError("NEVER-ECHO /private/path"),
                    ValueError("NEVER-ECHO"), subprocess.TimeoutExpired("NEVER-ECHO", 1),
                    subprocess.CalledProcessError(8, "NEVER-ECHO", output=b"NEVER-ECHO")]
        for error in failures:
            with self.subTest(error=type(error).__name__):
                code, result, _ = self.invoke([], error=error)
                self.assertEqual((code, result), (2, {"status": "InteropRefused", "production_enabled": False}))
        code, result, _ = self.invoke([], error=interop.BackendUnavailable())
        self.assertEqual((code, result), (3, {"status": "BackendUnavailable", "production_enabled": False}))


@unittest.skipUnless(LINUX_COMMANDS, "Linux owned-process supervision tests")
class OwnedCommandTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wobbegong-hpke-command.")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name)
        self.python = str(Path(sys.executable).resolve())
        self.managed = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
        self.original_handlers = {item: signal.getsignal(item) for item in self.managed}
        self.original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        self.children = []
        self.popen = subprocess.Popen
        self.patch = mock.patch.object(interop.subprocess, "Popen", side_effect=self.spawn)
        self.spawn_mock = self.patch.start()
        self.addCleanup(self.patch.stop)
        self.addCleanup(self.check_cleanup)

    def spawn(self, *args, **kwargs):
        child = self.popen(*args, **kwargs)
        self.children.append(child)
        return child

    def check_cleanup(self):
        # A bounded emergency cleanup runs before reporting a regression, using
        # only exact handles this test created (never a discovered ambient PID).
        failures = []
        for child in self.children:
            if child.returncode is None:
                failures.append("owned child was not reaped")
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait(timeout=5)
            for stream in (child.stdin, child.stdout):
                if not stream.closed:
                    failures.append("owned pipe was not closed")
                    stream.close()
            with self.assertRaises(ChildProcessError):
                os.waitpid(child.pid, os.WNOHANG)
        current = {item: signal.getsignal(item) for item in self.managed}
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        for item, handler in self.original_handlers.items():
            signal.signal(item, handler)
        signal.pthread_sigmask(signal.SIG_SETMASK, self.original_mask)
        self.assertEqual(current, self.original_handlers)
        self.assertEqual(mask, self.original_mask)
        self.assertEqual(failures, [])

    def command(self, code, *, data=b"", timeout=5, limit=4096):
        return interop._command([self.python, "-I", "-S", "-c", code], cwd=self.private,
                                env=interop._environment(), input=data, timeout=timeout, limit=limit)

    def test_normal_binary_io_stderr_exit_and_fixed_child_options(self):
        data = bytes(range(256)) * 20
        result = self.command("import os,sys; d=sys.stdin.buffer.read(); "
                              "sys.stdout.buffer.write(d); sys.stdout.buffer.flush(); "
                              "os.write(2,b'fixed-stderr'); sys.exit(7)", data=data, limit=len(data) + 12)
        self.assertEqual(result, interop.CommandResult(7, data + b"fixed-stderr"))
        options = self.spawn_mock.call_args.kwargs
        self.assertEqual(options["cwd"], self.private)
        self.assertTrue(options["close_fds"])
        self.assertTrue(options["start_new_session"])
        self.assertEqual(options["stderr"], subprocess.STDOUT)

    def test_exact_output_limit_passes_one_byte_over_refuses_and_reaps(self):
        self.assertEqual(self.command("import os; os.write(1,b'x'*4096)", limit=4096).output, b"x" * 4096)
        with self.assertRaises(interop.InteropRefused):
            self.command("import os,time; os.write(1,b'x'*4097); time.sleep(30)", limit=4096)
        self.assertEqual(self.children[-1].returncode, -signal.SIGKILL)

    def test_deadline_kills_reaps_and_closes_owned_child(self):
        started = time.monotonic()
        with self.assertRaises(interop.InteropRefused):
            self.command("import time; time.sleep(30)", timeout=0.2)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(self.children[-1].returncode, -signal.SIGKILL)

    def test_sigterm_sighup_sigint_interruptions_cleanup_and_restore_handlers(self):
        for item in self.managed:
            with self.subTest(signal=item):
                with self.assertRaises(interop.InteropRefused):
                    # Ignoring the signal would yield exit 0 after two seconds,
                    # before the five-second deadline, so timeout cannot pass it.
                    self.command("import os,signal,time; os.kill(os.getppid(), " + str(int(item)) +
                                 "); time.sleep(2)")
                self.assertEqual(self.children[-1].returncode, -signal.SIGKILL)
                self.assertEqual({number: signal.getsignal(number) for number in self.managed},
                                 self.original_handlers)

    def test_empty_input_is_eof_and_broken_input_pipe_refuses_boundedly(self):
        self.assertEqual(self.command("import sys; print(len(sys.stdin.buffer.read()))").output, b"0\n")
        with self.assertRaises(interop.InteropRefused):
            self.command("import os; os.close(0); os.write(1,b'closed')", data=b"x" * interop.MAX_FIXTURE)

    def test_closed_output_does_not_bypass_child_deadline_and_cleanup(self):
        code = "import os,time; os.close(1); os.close(2); time.sleep(30)"
        with self.assertRaises(interop.InteropRefused):
            self.command(code, timeout=0.2)
        self.assertEqual(self.children[-1].returncode, -signal.SIGKILL)

    def test_invalid_bounds_and_nondefault_sigchld_refuse_before_spawn(self):
        base = {"cwd": self.private, "env": interop._environment()}
        for extra in ({"timeout": 0}, {"timeout": 600.1}, {"limit": 0},
                      {"limit": interop.MAX_OUTPUT + 1}, {"input": b"x" * (interop.MAX_FIXTURE + 1)}):
            with self.subTest(options=tuple(extra)), self.assertRaises(interop.InteropRefused):
                interop._command([self.python, "-c", "raise AssertionError"], **base, **extra)
        original = signal.getsignal
        with mock.patch.object(interop.signal, "getsignal", side_effect=lambda item:
                               signal.SIG_IGN if item == signal.SIGCHLD else original(item)):
            with self.assertRaises(interop.InteropRefused):
                self.command("raise AssertionError")
        self.spawn_mock.assert_not_called()

    def test_failed_spawn_restores_handlers_without_live_child(self):
        with self.assertRaises(FileNotFoundError):
            interop._command([str(self.private / "never-created-executable")], cwd=self.private,
                             env=interop._environment(), timeout=1, limit=128)
        self.assertEqual(self.children, [])

    def test_group_signal_failure_still_reaps_exited_child_and_closes_pipes(self):
        # EOF and WNOWAIT have established direct-child exit before this fault.
        # No live process is left relying on the mocked failed group signal.
        with mock.patch.object(interop.os, "killpg", side_effect=PermissionError("fixed signal fault")):
            with self.assertRaises(PermissionError):
                self.command("pass")
        self.assertEqual(self.children[-1].returncode, 0)

    def test_normal_cleanup_signals_group_before_reaping_exact_leader(self):
        actual_killpg = os.killpg
        observed = []
        def checked_killpg(pgid, number):
            child = self.children[-1]
            self.assertEqual((pgid, number), (child.pid, signal.SIGKILL))
            self.assertIsNone(child.returncode)
            terminal = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            self.assertIsNotNone(terminal, "cleanup must retain its exited leader until group signal")
            observed.append(terminal.si_pid)
            return actual_killpg(pgid, number)
        with mock.patch.object(interop.os, "killpg", side_effect=checked_killpg):
            result = self.command("pass")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(observed, [self.children[-1].pid])


@unittest.skipUnless(os.environ.get("WOBBEGONG_RUN_HPKE_INTEROP_TESTS") == "1",
                     "explicit WOBBEGONG_RUN_HPKE_INTEROP_TESTS=1 required")
class NativeOpenSslTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Explicit opt-in with absent tools/APIs raises an error, never a skip.
        cc, _ = interop._tools()
        cls.temporary = tempfile.TemporaryDirectory(prefix="wobbegong-hpke-c-unit.")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.private = Path(cls.temporary.name)
        source = cls.private / "path_hpke_openssl.c"
        source.write_bytes(interop._read_regular(interop.C_SOURCE, 64 * 1024))
        cls.driver = cls.private / "path-hpke-openssl"
        cls.environment = interop._environment()
        built = interop._command([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                 str(source), "-o", str(cls.driver), "-lcrypto"],
                                cwd=cls.private, env=cls.environment, timeout=60)
        if built.returncode != 0:
            raise interop.BackendUnavailable()
        cls.driver.chmod(0o700)
        cls.fixture = interop._read_regular(interop.FIXTURE, interop.MAX_FIXTURE)
        lines = cls.fixture.splitlines()
        if len(lines) != 5 or cls.fixture[:len(HEADER)] != HEADER:
            raise AssertionError("published fixed fixture shape changed")
        cls.frames = []
        for case, line in enumerate(lines[2:]):
            fields = line.split(b" ")
            if len(fields) != 4 or fields[0] != f"case{case}".encode("ascii"):
                raise AssertionError("published fixed fixture case changed")
            cls.frames.append(bytes.fromhex(fields[3].decode("ascii")))

    def native(self, args, data=b""):
        return interop._command([str(self.driver), *args], cwd=self.private, env=self.environment,
                                input=data, timeout=30, limit=interop.MAX_FIXTURE)

    def assert_native_refused(self, args, data=b""):
        result = self.native(args, data)
        # A crash, sanitizer diagnostic or unavailable backend is not a valid
        # cryptographic/argument refusal, even though each exits unsuccessfully.
        self.assertIn(result.returncode, (1, 2))
        self.assertEqual(result.output, b"")

    def test_known_answer_and_vectors_match_exact_published_bytes(self):
        self.assertEqual(self.native(["known-answer"]), interop.CommandResult(0, FIXED_KAT))
        self.assertEqual(self.native(["vectors"]), interop.CommandResult(0, self.fixture))

    def test_three_seals_and_fixed_matching_opens_with_all_negative_controls(self):
        for case, (frame, size, prefix, negatives) in enumerate(zip(
                self.frames, (55, 312, 65478),
                (bytes.fromhex("a20017015831"), bytes.fromhex("a2001701590131"),
                 bytes.fromhex("a200170159ffbf")), (254, 510, 257))):
            with self.subTest(case=case):
                self.assertEqual(len(frame), size)
                self.assertTrue(frame.startswith(prefix))
                self.assertEqual(self.native([f"seal-{case}"]), interop.CommandResult(0, frame))
                self.assertEqual(self.native([f"open-{case}"], frame),
                                 interop.CommandResult(0, f"hpke-open-v1:{case}:{negatives}\n".encode("ascii")))

    def test_malformed_truncated_trailing_oversize_and_cross_case_frames_refuse(self):
        for case, frame in enumerate(self.frames):
            changed_schema = bytearray(frame)
            changed_schema[2] = 22
            changed_encapsulation = bytearray(frame)
            changed_encapsulation[6 if case == 0 else 7] ^= 1
            changed_ciphertext = bytearray(frame)
            changed_ciphertext[-1] ^= 1
            mutations = (b"", frame[:-1], frame + b"\x00", bytes(changed_schema),
                         bytes(changed_encapsulation), bytes(changed_ciphertext), self.frames[(case + 1) % 3])
            for index, data in enumerate(mutations):
                with self.subTest(case=case, mutation=index):
                    self.assert_native_refused([f"open-{case}"], data)
        self.assert_native_refused(["open-2"], b"x" * 65480)

    def test_unknown_modes_wrong_arity_and_noncanonical_case_names_refuse(self):
        for args in ([], ["known-answer", "extra"], ["vectors", "extra"], ["unknown"],
                     ["seal-3"], ["seal--1"], ["seal-00"], ["open-3"], ["open-00"],
                     ["open-0", "extra"], ["--help"]):
            with self.subTest(args=args):
                self.assert_native_refused(args)


if __name__ == "__main__":
    unittest.main()
