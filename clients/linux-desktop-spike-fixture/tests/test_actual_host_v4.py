from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

from wobbegong_linux_fixture.protocol import canonical_json_line, strict_json_loads
from wobbegong_linux_fixture.protocol_v4 import REPORT_V4_ID, load_fixed_fixture_v4


class ActualHostV4IntegrationTests(unittest.TestCase):
    def test_fixed_v4_child_round_trip_when_explicitly_configured(self) -> None:
        configured = os.environ.get("WOBBEGONG_RESPONSE_CORE_HOST")
        if configured is None:
            raise unittest.SkipTest("WOBBEGONG_RESPONSE_CORE_HOST is not set")
        host = Path(configured)
        if not host.is_absolute():
            raise AssertionError("WOBBEGONG_RESPONSE_CORE_HOST must be absolute")
        host = host.resolve(strict=True)
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(root / "run_fixture_v4.py"),
             "--core-host", str(host)], cwd="/", env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=60, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stderr, b"")
        report = strict_json_loads(result.stdout)
        self.assertEqual(result.stdout, canonical_json_line(report))
        self.assertTrue(report["passed"])
        self.assertEqual(report["report_id"], REPORT_V4_ID)
        fixture, digest = load_fixed_fixture_v4()
        self.assertEqual(report["fixture"]["sha256"], digest)
        self.assertEqual(report["fixture"]["version"], fixture["fixture_version"])
        self.assertFalse(report["host_path_included"])
        self.assertEqual(len(report["observations"]["steps"]), len(fixture["steps"]))


if __name__ == "__main__":
    unittest.main()
