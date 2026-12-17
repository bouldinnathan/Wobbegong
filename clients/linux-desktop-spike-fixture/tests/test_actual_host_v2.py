from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from wobbegong_linux_fixture.protocol import canonical_json_line, strict_json_loads
from wobbegong_linux_fixture.protocol_v2 import REPORT_V2_ID
from wobbegong_linux_fixture.runner_v2 import run_fixture_v2


class ActualHostV2IntegrationTests(unittest.TestCase):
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
        proxy = root / ("trailing-v2-proxy" if trailing else "v2-proxy")
        proxy.write_text(
            "#!/usr/bin/python3 -I\n"
            "import os\n"
            "import subprocess\n"
            "import sys\n"
            f"host = {str(host)!r}\n"
            "if (os.getcwd() != '/' or set(os.environ) != {'LANG', 'LC_ALL'} "
            "or os.getsid(0) != os.getpid() or sys.argv[1:] != "
            "['--stdio-protocol-v2']):\n"
            "    raise SystemExit(97)\n"
            "child = subprocess.Popen(\n"
            "    [host, '--stdio-protocol-v2'],\n"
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

    def test_canonical_v2_cli_report_from_actual_host(self) -> None:
        host = self._configured_host()
        runner = Path(__file__).resolve().parents[1] / "run_fixture_v2.py"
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
        self.assertTrue(report["passed"])
        self.assertEqual(report["report_id"], REPORT_V2_ID)
        self.assertEqual(
            report["fixture"],
            {
                "id": "org.wobbegong.linux-desktop-spike-fixture/v2",
                "sha256": "953b7b604d1c757927feffcdb231b7027361b91615dcb4c08ffa044609f61cb3",
                "version": {"major": 2, "minor": 0},
            },
        )
        self.assertFalse(report["host_path_included"])
        self.assertFalse(report["host_artifact"]["path_included"])
        self.assertRegex(report["host_artifact"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(len(report["observations"]["steps"]), 14)
        self.assertEqual(
            [step["sequence"] for step in report["observations"]["steps"]],
            list(range(1, 15)),
        )
        self.assertEqual(
            report["observations"]["steps"][-1]["operation"], "timeline_page"
        )
        self.assertEqual(report["moratoria"]["wire_denial"], "both")
        self.assertIn("process_sandbox_or_descendant_containment", report["nonclaims"])

    def test_v2_runner_binds_cli_flag_and_rejects_trailing_output(self) -> None:
        host = self._configured_host()
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            report = run_fixture_v2(str(self._write_proxy(root, host, trailing=False)))
            self.assertTrue(report["passed"])

            from wobbegong_linux_fixture.protocol import FixtureError

            with self.assertRaises(FixtureError) as raised:
                run_fixture_v2(str(self._write_proxy(root, host, trailing=True)))
            self.assertEqual(raised.exception.code, "UnexpectedTrailingOutput")


if __name__ == "__main__":
    unittest.main()
