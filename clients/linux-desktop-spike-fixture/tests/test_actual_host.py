from __future__ import annotations

import ctypes
import hashlib
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from wobbegong_linux_fixture import runner as fixture_runner
from wobbegong_linux_fixture.protocol import (
    REPORT_ID,
    canonical_json_line,
    strict_json_loads,
)
from wobbegong_linux_fixture.runner import FixtureError, run_fixture


class ActualHostIntegrationTests(unittest.TestCase):
    @staticmethod
    def _write_proxy(
        root: Path,
        host: Path,
        name: str,
        behavior: str,
    ) -> Path:
        proxy = root / name
        proxy.write_text(
            "#!/usr/bin/python3 -I\n"
            "import os\n"
            "import signal\n"
            "import subprocess\n"
            "import sys\n"
            "import time\n"
            f"host = {str(host.resolve(strict=True))!r}\n"
            "if (os.getcwd() != '/' or set(os.environ) != {'LANG', 'LC_ALL'} "
            "or os.getsid(0) != os.getpid() or sys.argv[1:] != "
            "['--stdio-protocol-v1']):\n"
            "    raise SystemExit(97)\n"
            "child = subprocess.Popen(\n"
            "    [host, '--stdio-protocol-v1'],\n"
            "    stdin=sys.stdin.buffer,\n"
            "    stdout=sys.stdout.buffer,\n"
            "    stderr=subprocess.DEVNULL,\n"
            "    close_fds=True,\n"
            ")\n"
            "return_code = child.wait()\n"
            + behavior
            + "\n",
            encoding="utf-8",
        )
        proxy.chmod(0o755)
        return proxy.resolve(strict=True)

    def test_canonical_cli_report_from_actual_host(self) -> None:
        configured = os.environ.get("WOBBEGONG_CORE_HOST")
        if configured is None:
            self.skipTest("WOBBEGONG_CORE_HOST is not set")
        host = Path(configured)
        self.assertTrue(host.is_absolute())
        runner = Path(__file__).resolve().parents[1] / "run_fixture.py"
        completed = subprocess.run(
            [sys.executable, "-I", "-B", str(runner), "--core-host", str(host)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            check=False,
            timeout=30,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stderr, b"")
        report = strict_json_loads(completed.stdout)
        self.assertEqual(completed.stdout, canonical_json_line(report))
        self.assertEqual(
            set(report),
            {
                "fixture",
                "host_artifact",
                "host_path_included",
                "moratoria",
                "nonclaims",
                "observations",
                "passed",
                "report_id",
            },
        )
        self.assertTrue(report["passed"])
        self.assertEqual(report["report_id"], REPORT_ID)
        self.assertFalse(report["host_path_included"])
        self.assertEqual(set(report["host_artifact"]), {"path_included", "sha256"})
        self.assertFalse(report["host_artifact"]["path_included"])
        self.assertRegex(report["host_artifact"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(report["moratoria"]["independent"])
        self.assertEqual(report["moratoria"]["wire_denial"], "both")
        self.assertEqual(len(report["observations"]["steps"]), 8)
        self.assertEqual(
            [step["sequence"] for step in report["observations"]["steps"]],
            list(range(1, 9)),
        )
        self.assertTrue(
            all(
                type(step["elapsed_ns"]) is int and step["elapsed_ns"] >= 0
                for step in report["observations"]["steps"]
            )
        )
        self.assertGreaterEqual(
            report["observations"]["startup_to_first_response_ns"],
            report["observations"]["spawn_ns"],
        )
        self.assertGreaterEqual(
            report["observations"]["total_ns"],
            report["observations"]["startup_to_first_response_ns"],
        )
        self.assertTrue(
            report["observations"]["timings_are_observations_not_thresholds"]
        )

    def test_bound_proxy_identity_nonzero_trailing_and_stuck_shutdown(self) -> None:
        configured = os.environ.get("WOBBEGONG_CORE_HOST")
        if configured is None:
            self.skipTest("WOBBEGONG_CORE_HOST is not set")
        host = Path(configured).resolve(strict=True)
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            successful = self._write_proxy(
                root,
                host,
                "successful-proxy",
                "raise SystemExit(return_code)",
            )
            report = run_fixture(str(successful))
            self.assertTrue(report["passed"])
            self.assertEqual(
                report["host_artifact"]["sha256"],
                hashlib.sha256(successful.read_bytes()).hexdigest(),
            )

            cases = (
                (
                    "nonzero-proxy",
                    "raise SystemExit(7)",
                    "HostNonzeroExit",
                ),
                (
                    "trailing-proxy",
                    "sys.stdout.buffer.write(b'x')\n"
                    "sys.stdout.buffer.flush()\n"
                    "raise SystemExit(return_code)",
                    "UnexpectedTrailingOutput",
                ),
                (
                    "stuck-proxy",
                    "time.sleep(60)\nraise SystemExit(return_code)",
                    "HostShutdownFailure",
                ),
            )
            for name, behavior, expected_code in cases:
                with self.subTest(name=name):
                    proxy = self._write_proxy(root, host, name, behavior)
                    with self.assertRaises(FixtureError) as raised:
                        run_fixture(str(proxy))
                    self.assertEqual(raised.exception.code, expected_code)

    def test_sealed_snapshot_resists_a_preexisting_source_writer(self) -> None:
        configured = os.environ.get("WOBBEGONG_CORE_HOST")
        if configured is None:
            self.skipTest("WOBBEGONG_CORE_HOST is not set")
        host = Path(configured).resolve(strict=True)
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            proxy = self._write_proxy(
                root,
                host,
                "snapshot-proxy",
                "raise SystemExit(return_code)",
            )
            original = proxy.read_bytes()
            replacement = b"#!/bin/sh\nexit 91\n"
            writer = os.open(proxy, os.O_WRONLY)
            real_popen = subprocess.Popen
            spawn_calls = 0

            def mutate_source_then_spawn(*args: object, **kwargs: object) -> object:
                nonlocal spawn_calls
                spawn_calls += 1
                os.lseek(writer, 0, os.SEEK_SET)
                remaining = memoryview(replacement)
                while remaining:
                    written = os.write(writer, remaining)
                    self.assertGreater(written, 0)
                    remaining = remaining[written:]
                os.ftruncate(writer, len(replacement))
                os.fsync(writer)
                return real_popen(*args, **kwargs)  # type: ignore[arg-type]

            try:
                with patch.object(
                    fixture_runner.subprocess,
                    "Popen",
                    new=mutate_source_then_spawn,
                ):
                    report = run_fixture(str(proxy))
            finally:
                os.close(writer)

            self.assertEqual(spawn_calls, 1)
            self.assertTrue(report["passed"])
            self.assertEqual(proxy.read_bytes(), replacement)
            self.assertEqual(
                report["host_artifact"]["sha256"],
                hashlib.sha256(original).hexdigest(),
            )

    def test_new_process_group_escape_is_an_explicit_nonclaim(self) -> None:
        configured = os.environ.get("WOBBEGONG_CORE_HOST")
        if configured is None:
            self.skipTest("WOBBEGONG_CORE_HOST is not set")
        host = Path(configured).resolve(strict=True)

        libc = ctypes.CDLL(None, use_errno=True)
        prctl = getattr(libc, "prctl", None)
        if prctl is None:
            self.skipTest("Linux prctl is unavailable")
        previous_subreaper = ctypes.c_int()
        if prctl(37, ctypes.byref(previous_subreaper), 0, 0, 0) != 0:
            self.skipTest("cannot query child-subreaper state")
        if prctl(36, 1, 0, 0, 0) != 0:
            self.skipTest("cannot become a child subreaper")

        escaped_pid: int | None = None
        try:
            with tempfile.TemporaryDirectory() as temporary_directory:
                root = Path(temporary_directory)
                state_file = root / "escaped.state"
                behavior = (
                    "descendant = os.fork()\n"
                    "if descendant == 0:\n"
                    "    os.setpgid(0, 0)\n"
                    "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                    f"    with open({str(state_file)!r}, 'w', encoding='ascii') as stream:\n"
                    "        stream.write(f'{os.getpid()} {os.getsid(0)} {os.getpgrp()}')\n"
                    "    for descriptor in (0, 1, 2):\n"
                    "        try:\n"
                    "            os.close(descriptor)\n"
                    "        except OSError:\n"
                    "            pass\n"
                    "    time.sleep(60)\n"
                    "    os._exit(0)\n"
                    "for _ in range(1000):\n"
                    "    try:\n"
                    f"        if os.path.getsize({str(state_file)!r}) > 0:\n"
                    "            break\n"
                    "    except OSError:\n"
                    "        pass\n"
                    "    time.sleep(0.001)\n"
                    "raise SystemExit(return_code)"
                )
                proxy = self._write_proxy(root, host, "setpgid-proxy", behavior)
                report = run_fixture(str(proxy))
                self.assertTrue(report["passed"])
                self.assertTrue(state_file.is_file())
                escaped_pid, escaped_session, escaped_group = map(
                    int,
                    state_file.read_text(encoding="ascii").split(),
                )
                self.assertEqual(escaped_group, escaped_pid)
                self.assertNotEqual(escaped_session, escaped_pid)

                proc_fields = (
                    Path(f"/proc/{escaped_pid}/stat")
                    .read_text(encoding="ascii")
                    .rsplit(")", 1)[1]
                    .split()
                )
                self.assertNotEqual(proc_fields[0], "Z")
                self.assertEqual(int(proc_fields[2]), escaped_group)
                self.assertEqual(int(proc_fields[3]), escaped_session)

                os.kill(escaped_pid, signal.SIGKILL)
                waited_pid, _ = os.waitpid(escaped_pid, 0)
                self.assertEqual(waited_pid, escaped_pid)
                escaped_pid = None
        finally:
            if escaped_pid is not None:
                try:
                    os.kill(escaped_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    os.waitpid(escaped_pid, 0)
                except ChildProcessError:
                    pass
            prctl(36, previous_subreaper.value, 0, 0, 0)

    def test_descendant_holding_protocol_pipe_is_killed_before_leader_reap(self) -> None:
        configured = os.environ.get("WOBBEGONG_CORE_HOST")
        if configured is None:
            self.skipTest("WOBBEGONG_CORE_HOST is not set")
        host = Path(configured).resolve(strict=True)
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            pid_file = root / "descendant.pid"
            behavior = (
                "descendant = os.fork()\n"
                "if descendant == 0:\n"
                "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                f"    with open({str(pid_file)!r}, 'w', encoding='ascii') as stream:\n"
                "        stream.write(str(os.getpid()))\n"
                "    time.sleep(60)\n"
                "    os._exit(0)\n"
                "for _ in range(1000):\n"
                f"    if os.path.exists({str(pid_file)!r}):\n"
                "        break\n"
                "    time.sleep(0.001)\n"
                "raise SystemExit(return_code)"
            )
            proxy = self._write_proxy(root, host, "descendant-proxy", behavior)
            with self.assertRaises(FixtureError) as raised:
                run_fixture(str(proxy))
            self.assertEqual(raised.exception.code, "HostShutdownFailure")
            self.assertTrue(pid_file.is_file())
            descendant_pid = int(pid_file.read_text(encoding="ascii"))
            deadline = time.monotonic() + 1.0
            while Path(f"/proc/{descendant_pid}").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertFalse(Path(f"/proc/{descendant_pid}").exists())


if __name__ == "__main__":
    unittest.main()
