"""Actual host death with an outstanding request; no simulated response."""
from __future__ import annotations

import os
from pathlib import Path
import signal
import subprocess
import time
import unittest
from unittest.mock import patch

from wobbegong_linux_fixture import runner


class PendingResponseDeathTests(unittest.TestCase):
    def test_host_death_before_first_response_fails_and_reaps(self) -> None:
        configured = os.environ.get("WOBBEGONG_CORE_HOST")
        if configured is None:
            self.skipTest("WOBBEGONG_CORE_HOST is not set")
        host = Path(configured).resolve(strict=True)
        children: list[subprocess.Popen[bytes]] = []
        original_spawn = subprocess.Popen
        original_write = runner._write_all
        writes = 0

        def stopped_spawn(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
            child = original_spawn(*args, **kwargs)
            children.append(child)
            os.kill(child.pid, signal.SIGSTOP)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                pid, status = os.waitpid(child.pid, os.WNOHANG | os.WUNTRACED)
                if pid:
                    self.assertTrue(os.WIFSTOPPED(status))
                    return child
                time.sleep(0.001)
            self.fail("owned host did not stop before request")

        def write_then_kill(fd: int, data: bytes, deadline: float) -> None:
            nonlocal writes
            self.assertEqual(len(children), 1)
            self.assertEqual(writes, 0)
            self.assertGreater(len(data), 4)
            self.assertLessEqual(len(data), 4096)
            original_write(fd, data, deadline)
            writes += 1
            # The stopped host cannot consume the queued request or respond.
            children[0].kill()

        try:
            with patch.object(runner.subprocess, "Popen", side_effect=stopped_spawn), \
                    patch.object(runner, "_write_all", side_effect=write_then_kill):
                with self.assertRaises(runner.FixtureError) as raised:
                    runner.run_fixture(str(host))
            self.assertEqual(raised.exception.code, "HostIoFailure")
            self.assertEqual(writes, 1)
            self.assertEqual(len(children), 1)
            child = children[0]
            self.assertEqual(child.returncode, -signal.SIGKILL)
            self.assertIsNotNone(child.stdin)
            self.assertIsNotNone(child.stdout)
            self.assertTrue(child.stdin.closed)
            self.assertTrue(child.stdout.closed)
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=3)
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        stream.close()


if __name__ == "__main__":
    unittest.main()
