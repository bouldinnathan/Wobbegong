"""Executable supplemental examples and fail-closed protocol migration checks."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import unittest

from wobbegong_linux_fixture.protocol import canonical_json_payload, strict_json_loads
from wobbegong_linux_fixture.protocol_v2 import expected_v2_response_for_step
from wobbegong_linux_fixture.protocol_v4 import INVALIDATES


class VersionExamplesTests(unittest.TestCase):
    def host(self, version: int, *, default: bool = False) -> Path:
        variable = "WOBBEGONG_RESPONSE_CORE_HOST" if version == 4 and not default else "WOBBEGONG_CORE_HOST"
        configured = os.environ.get(variable)
        if configured is None:
            self.skipTest(f"{variable} is not set")
        path = Path(configured)
        self.assertTrue(path.is_absolute())
        return path.resolve(strict=True)

    @staticmethod
    def request(version: int, sequence: int, operation: str, arguments: dict) -> dict:
        return {"arguments": arguments, "operation": operation,
                "protocol": f"org.wobbegong.client-core-stdio/v{version}",
                "request_id": sequence, "version": {"major": version, "minor": 0}}

    def exchange(self, version: int, requests: list[dict], *, default: bool = False):
        payloads = [canonical_json_payload(value) for value in requests]
        self.assertTrue(all(0 < len(value) <= 65536 for value in payloads))
        data = b"".join(len(value).to_bytes(4, "big") + value for value in payloads)
        self.assertLess(len(data), 65536)
        result = subprocess.run(
            [str(self.host(version, default=default)), f"--stdio-protocol-v{version}"],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}, cwd="/", timeout=10,
        )
        self.assertEqual(result.stderr, b"")
        self.assertLess(len(result.stdout), 1048576)
        responses = []
        cursor = 0
        while cursor < len(result.stdout):
            self.assertGreaterEqual(len(result.stdout) - cursor, 4)
            size = int.from_bytes(result.stdout[cursor:cursor + 4], "big")
            self.assertTrue(0 < size <= 65536)
            cursor += 4
            self.assertGreaterEqual(len(result.stdout) - cursor, size)
            payload = result.stdout[cursor:cursor + size]
            value = strict_json_loads(payload)
            self.assertEqual(payload, canonical_json_payload(value))
            responses.append(value)
            cursor += size
        return result.returncode, responses

    def test_v2_browsing_examples_keep_exact_results_in_v3_and_v4(self) -> None:
        fixture = json.loads((Path(__file__).resolve().parents[1] / "fixture.v2.json").read_bytes())
        for version in (3, 4):
            with self.subTest(version=version):
                requests = [self.request(version, s["sequence"], s["operation"], s["arguments"])
                            for s in fixture["steps"]]
                code, responses = self.exchange(version, requests)
                self.assertEqual(code, 0)
                expected = []
                generation = 1
                for step in fixture["steps"]:
                    value = expected_v2_response_for_step(step)
                    value["protocol"] = f"org.wobbegong.client-core-stdio/v{version}"
                    value["version"]["major"] = version
                    if version == 4:
                        generation += int(step["operation"] in INVALIDATES)
                        value["view_generation"] = generation
                    expected.append(value)
                self.assertEqual(responses, expected)

    def test_v4_diagnostics_example_is_exact_and_bounded(self) -> None:
        operations = ["get_status", "create_profile", "approve_second_device",
                      "unlock_profile", "export_diagnostics"]
        code, responses = self.exchange(4, [self.request(4, i, op, {})
                                           for i, op in enumerate(operations, 1)])
        self.assertEqual(code, 0)
        self.assertEqual(len(responses), 5)
        self.assertTrue(all(value["ok"] for value in responses))
        text = ("wobbegong-client-core-api-diagnostics-v1\napi=1.0\n"
                "fixture=synthetic-linux-boundary\nnetwork=absent\nstable_projection=false\n"
                "platform_support=false\ncrypto_economic_moratorium=active\n"
                "workload_safety_moratorium=active\nscope=authorized-profile\n"
                "active_profiles=1\nactive_sessions=1\npending_actions=0\n"
                "pending_requests=0\nterminal_requests=0\n")
        self.assertLessEqual(len(text.encode()), 1024)
        self.assertEqual(responses[-1], {
            "ok": True, "protocol": "org.wobbegong.client-core-stdio/v4",
            "request_id": 5, "version": {"major": 4, "minor": 0}, "view_generation": 2,
            "result": {"diagnostics": {"format_version": {"major": 1, "minor": 0}, "text": text}},
        })

    def test_minor_version_refusal_consumes_id_without_fallback(self) -> None:
        for version in range(1, 5):
            with self.subTest(version=version):
                bad = self.request(version, 1, "get_status", {})
                bad["version"]["minor"] = 1
                code, responses = self.exchange(version, [bad, self.request(version, 2, "get_status", {})])
                self.assertEqual(code, 0)
                expected = {"ok": False, "error": {"code": "VersionMismatch"},
                            "protocol": bad["protocol"], "request_id": 1,
                            "version": {"major": version, "minor": 0}}
                if version == 4:
                    expected["view_generation"] = 1
                self.assertEqual(len(responses), 2)
                self.assertEqual(responses[0], expected)
                self.assertTrue(responses[1]["ok"])
                self.assertEqual(responses[1]["request_id"], 2)

    def test_cross_mode_envelopes_never_dispatch_later_requests(self) -> None:
        for mode in range(1, 5):
            for foreign in range(1, 5):
                if mode == foreign:
                    continue
                with self.subTest(mode=mode, foreign=foreign):
                    code, responses = self.exchange(mode, [self.request(foreign, 1, "get_status", {}),
                                                           self.request(mode, 2, "get_status", {})])
                    self.assertNotEqual(code, 0)
                    self.assertEqual(responses, [])

    def test_diagnostics_remains_absent_from_legacy_modes(self) -> None:
        for version in range(1, 4):
            with self.subTest(version=version):
                code, responses = self.exchange(version, [self.request(version, 1, "export_diagnostics", {}),
                                                          self.request(version, 2, "get_status", {})])
                self.assertNotEqual(code, 0)
                self.assertEqual(responses, [])

    def test_default_build_does_not_silently_enable_v4(self) -> None:
        code, responses = self.exchange(4, [self.request(4, 1, "get_status", {})], default=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(responses, [])


if __name__ == "__main__":
    unittest.main()
