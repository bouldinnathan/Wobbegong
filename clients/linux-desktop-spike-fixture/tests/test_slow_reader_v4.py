"""Actual synthetic host output backpressure; no GUI or native authority claim."""
from __future__ import annotations

import array
import copy
import fcntl
import os
from pathlib import Path
import select
import subprocess
import termios
import time
import unittest

from wobbegong_linux_fixture.protocol import canonical_json_payload, strict_json_loads
from wobbegong_linux_fixture.protocol_v4 import (
    expected_v4_response_for_step, load_fixed_fixture_v4, request_for_v4_step,
)


class SlowReaderV4Tests(unittest.TestCase):
    def test_unread_output_backpressures_input_and_resumes_without_loss(self) -> None:
        configured = os.environ.get("WOBBEGONG_RESPONSE_CORE_HOST")
        if configured is None:
            self.skipTest("WOBBEGONG_RESPONSE_CORE_HOST is not set")
        host = Path(configured)
        self.assertTrue(host.is_absolute())
        fixture, _ = load_fixed_fixture_v4()
        steps = []
        frames = []
        for sequence in range(1, 1025):
            step = copy.deepcopy(fixture["steps"][0])
            self.assertEqual(step["operation"], "get_status")
            step["sequence"] = sequence
            steps.append(step)
            payload = canonical_json_payload(request_for_v4_step(step))
            frames.append(len(payload).to_bytes(4, "big") + payload)
        data = b"".join(frames)
        self.assertLess(len(data), 1_048_576)
        largest_response = max(
            4 + len(canonical_json_payload(expected_v4_response_for_step(step, 1)))
            for step in steps
        )
        self.assertLess(largest_response, 4096)
        child = subprocess.Popen(
            [str(host.resolve(strict=True)), "--stdio-protocol-v4"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}, cwd="/", bufsize=0,
        )
        try:
            assert child.stdin is not None and child.stdout is not None
            # Force a small real kernel pipe, without relying on its ambient size.
            for stream in (child.stdin, child.stdout):
                self.assertEqual(fcntl.fcntl(stream, fcntl.F_SETPIPE_SZ, 4096), 4096)
            os.set_blocking(child.stdin.fileno(), False)
            sent = 0
            deadline = time.monotonic() + 5
            blocked = False
            while time.monotonic() < deadline and sent < len(data):
                self.assertIsNone(child.poll())
                try:
                    sent += os.write(child.stdin.fileno(), data[sent:sent + 4096])
                except BlockingIOError:
                    queued = array.array("i", [0])
                    fcntl.ioctl(child.stdout, termios.FIONREAD, queued, True)
                    # Observe sustained input backpressure while output is unread.
                    _, writable, _ = select.select([], [child.stdin], [], 0.1)
                    if queued[0] >= 4096 - largest_response and not writable:
                        blocked = True
                        break
            self.assertTrue(blocked, "host must backpressure before accepting the full burst")
            self.assertLess(sent, len(data))
            self.assertIsNone(child.poll())
            # communicate drains output while delivering only the unsent suffix.
            output, errors = child.communicate(data[sent:], timeout=10)
            self.assertEqual(child.returncode, 0)
            self.assertEqual(errors, b"")
            self.assertLess(len(output), 2_097_152)
            cursor = 0
            for step in steps:
                self.assertGreaterEqual(len(output) - cursor, 4)
                size = int.from_bytes(output[cursor:cursor + 4], "big")
                self.assertTrue(0 < size <= 65_536)
                cursor += 4
                self.assertGreaterEqual(len(output) - cursor, size)
                response = strict_json_loads(output[cursor:cursor + size])
                self.assertEqual(response, expected_v4_response_for_step(step, 1))
                cursor += size
            self.assertEqual(cursor, len(output), "no duplicate or trailing response")
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            for stream in (child.stdin, child.stdout, child.stderr):
                if stream is not None:
                    stream.close()
