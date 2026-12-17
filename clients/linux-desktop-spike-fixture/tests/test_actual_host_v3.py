from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from wobbegong_linux_fixture.protocol import (
    FixtureError,
    canonical_json_line,
    strict_json_loads,
)
from wobbegong_linux_fixture.protocol_v3 import REPORT_V3_ID
from wobbegong_linux_fixture.runner_v3 import run_fixture_v3


V3_SHA256 = "c28646841cfd0a430bf1d5887a3ab9b028f5af6a6d4d399a485c1cdf2b9bea94"


class ActualHostV3IntegrationTests(unittest.TestCase):
    @staticmethod
    def _configured_host() -> Path:
        configured = os.environ.get("WOBBEGONG_CORE_HOST")
        if configured is None:
            raise unittest.SkipTest("WOBBEGONG_CORE_HOST is not set")
        host = Path(configured)
        if not host.is_absolute():
            raise AssertionError("WOBBEGONG_CORE_HOST must be absolute")
        return host.resolve(strict=True)

    @staticmethod
    def _write_proxy(root: Path, host: Path, *, trailing: bool) -> Path:
        proxy = root / ("trailing-v3-proxy" if trailing else "v3-proxy")
        proxy.write_text(
            "#!/usr/bin/python3 -I\n"
            "import os\n"
            "import subprocess\n"
            "import sys\n"
            f"host = {str(host)!r}\n"
            "if (os.getcwd() != '/' or set(os.environ) != {'LANG', 'LC_ALL'} "
            "or os.getsid(0) != os.getpid() or sys.argv[1:] != "
            "['--stdio-protocol-v3']):\n"
            "    raise SystemExit(97)\n"
            "child = subprocess.Popen(\n"
            "    [host, '--stdio-protocol-v3'],\n"
            "    stdin=sys.stdin.buffer,\n"
            "    stdout=sys.stdout.buffer,\n"
            "    stderr=subprocess.DEVNULL,\n"
            "    close_fds=True,\n"
            ")\n"
            "return_code = child.wait()\n"
            + (
                "sys.stdout.buffer.write(b'x')\n"
                "sys.stdout.buffer.flush()\n"
                if trailing
                else ""
            )
            + "raise SystemExit(return_code)\n",
            encoding="utf-8",
        )
        proxy.chmod(0o755)
        return proxy.resolve(strict=True)

    def test_canonical_v3_cli_report_from_actual_host(self) -> None:
        host = self._configured_host()
        runner = Path(__file__).resolve().parents[1] / "run_fixture_v3.py"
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
        self.assertEqual(completed.returncode, 0, completed.stdout)
        self.assertEqual(completed.stderr, b"")
        report = strict_json_loads(completed.stdout)
        self.assertEqual(completed.stdout, canonical_json_line(report))
        self.assertTrue(report["passed"])
        self.assertEqual(report["report_id"], REPORT_V3_ID)
        self.assertEqual(
            report["fixture"],
            {
                "id": "org.wobbegong.linux-desktop-spike-fixture/v3",
                "sha256": V3_SHA256,
                "version": {"major": 3, "minor": 0},
            },
        )
        self.assertFalse(report["host_path_included"])
        self.assertFalse(report["host_artifact"]["path_included"])
        self.assertRegex(report["host_artifact"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(len(report["observations"]["steps"]), 36)
        self.assertEqual(
            [step["sequence"] for step in report["observations"]["steps"]],
            list(range(1, 37)),
        )
        self.assertEqual(
            report["observations"]["steps"][-1]["operation"],
            "composer_preview",
        )
        self.assertEqual(report["moratoria"]["wire_denial"], "both")
        self.assertIn("production_common_vertical_slice", report["nonclaims"])

    def test_v3_runner_binds_cli_flag_and_rejects_trailing_output(self) -> None:
        host = self._configured_host()
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            report = run_fixture_v3(
                str(self._write_proxy(root, host, trailing=False))
            )
            self.assertTrue(report["passed"])

            with self.assertRaises(FixtureError) as raised:
                run_fixture_v3(str(self._write_proxy(root, host, trailing=True)))
            self.assertEqual(raised.exception.code, "UnexpectedTrailingOutput")


if __name__ == "__main__":
    unittest.main()
