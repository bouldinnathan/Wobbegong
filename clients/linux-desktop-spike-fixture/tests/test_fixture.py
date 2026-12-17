from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from wobbegong_linux_fixture import protocol as fixture_protocol
from wobbegong_linux_fixture.protocol import (
    MAX_FRAME_BYTES,
    FixtureError,
    canonical_json_line,
    expected_fixture,
    expected_response_for_step,
    frame_payload,
    load_committed_fixture,
    load_fixture_bytes,
    strict_json_loads,
    validate_response,
)
from wobbegong_linux_fixture.runner import (
    _read_response,
    _validate_host_path,
    main,
    run_fixture,
)


class CanonicalFixtureTests(unittest.TestCase):
    def test_committed_fixture_is_canonical_exact_and_ordered(self) -> None:
        fixture, digest = load_committed_fixture()
        self.assertEqual(fixture, expected_fixture())
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(
            [step["sequence"] for step in fixture["steps"]],
            list(range(1, 9)),
        )
        self.assertEqual(
            [step["operation"] for step in fixture["steps"]],
            [
                "get_status",
                "create_profile",
                "approve_second_device",
                "unlock_profile",
                "verify_contribution_disabled",
                "verify_contribution_disabled",
                "verify_contribution_disabled",
                "lock_profile",
            ],
        )
        self.assertEqual(
            [
                step["arguments"]["resource"]
                for step in fixture["steps"][4:7]
            ],
            ["storage", "bandwidth", "compute"],
        )

    def test_committed_fixture_read_is_bounded_regular_and_nonsymlink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            oversized = root / "oversized.json"
            oversized.write_bytes(b"x" * (MAX_FRAME_BYTES + 1))
            link = root / "fixture-link.json"
            link.symlink_to(oversized)

            for candidate in (oversized, link, root):
                with self.subTest(candidate=candidate):
                    with patch.object(fixture_protocol, "_FIXTURE_PATH", candidate):
                        with self.assertRaises(FixtureError) as raised:
                            load_committed_fixture()
                    self.assertEqual(raised.exception.code, "FixtureUnavailable")

    def test_value_sequence_moratorium_and_redaction_mutations_fail(self) -> None:
        fixture = expected_fixture()
        mutations = []

        changed_protocol = copy.deepcopy(fixture)
        changed_protocol["protocol"]["protocol_id"] = "wrong"
        mutations.append(changed_protocol)

        reordered = copy.deepcopy(fixture)
        reordered["steps"][0], reordered["steps"][1] = (
            reordered["steps"][1],
            reordered["steps"][0],
        )
        mutations.append(reordered)

        weakened = copy.deepcopy(fixture)
        weakened["moratoria"]["crypto_economic"]["status"] = "inactive"
        mutations.append(weakened)

        wrong_denial = copy.deepcopy(fixture)
        wrong_denial["steps"][4]["expect"]["error"]["moratorium"] = "economic"
        mutations.append(wrong_denial)

        leaked_lock = copy.deepcopy(fixture)
        leaked_lock["steps"][7]["expect"]["result"]["rooms"] = []
        mutations.append(leaked_lock)

        unknown = copy.deepcopy(fixture)
        unknown["extra"] = True
        mutations.append(unknown)

        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(FixtureError) as raised:
                    load_fixture_bytes(canonical_json_line(mutation))
                self.assertEqual(raised.exception.code, "FixtureMismatch")

    def test_noncanonical_whitespace_and_duplicate_key_fail(self) -> None:
        fixture = expected_fixture()
        pretty = (json.dumps(fixture, indent=2, sort_keys=True) + "\n").encode()
        with self.assertRaises(FixtureError) as raised:
            load_fixture_bytes(pretty)
        self.assertEqual(raised.exception.code, "NoncanonicalFixture")

        canonical = canonical_json_line(fixture)
        duplicate = canonical.replace(
            b'{"bounds":',
            b'{"fixture_id":"duplicate","bounds":',
            1,
        )
        with self.assertRaises(FixtureError) as raised:
            load_fixture_bytes(duplicate)
        self.assertEqual(raised.exception.code, "InvalidJson")

    def test_hostile_json_classes_and_frame_bounds_fail(self) -> None:
        nested: object = True
        for _ in range(10):
            nested = {"value": nested}
        hostile = [
            b'{"value":null}',
            b'{"value":-1}',
            b'{"value":1.5}',
            b'{"value":NaN}',
            b'{"value":"\\u0000"}',
            b'{"value":true,"value":false}',
            json.dumps({"value": "x" * 4_097}).encode(),
            json.dumps({"value": list(range(129))}).encode(),
            json.dumps({f"k{index}": True for index in range(33)}).encode(),
            json.dumps({"value": 1 << 63}).encode(),
            json.dumps({"InvalidKey": True}).encode(),
            json.dumps(nested).encode(),
        ]
        for payload in hostile:
            with self.subTest(payload=payload):
                with self.assertRaises(FixtureError) as raised:
                    strict_json_loads(payload)
                self.assertEqual(raised.exception.code, "InvalidJson")

        for payload in (b"", b"x" * (MAX_FRAME_BYTES + 1)):
            with self.subTest(length=len(payload)):
                with self.assertRaises(FixtureError) as raised:
                    frame_payload(payload)
                self.assertEqual(raised.exception.code, "FrameBound")

    def test_incoming_frames_handle_fragmentation_and_fail_closed(self) -> None:
        payload = b'{"value":true}'
        frame = struct.pack(">I", len(payload)) + payload
        read_descriptor, write_descriptor = os.pipe()

        def write_fragments() -> None:
            try:
                for chunk in (frame[:1], frame[1:4], frame[4:9], frame[9:]):
                    os.write(write_descriptor, chunk)
                    time.sleep(0.002)
            finally:
                os.close(write_descriptor)

        writer = threading.Thread(target=write_fragments)
        writer.start()
        try:
            self.assertEqual(
                _read_response(read_descriptor, time.monotonic() + 1.0),
                {"value": True},
            )
        finally:
            os.close(read_descriptor)
            writer.join(timeout=1.0)
        self.assertFalse(writer.is_alive())

        cases = (
            (struct.pack(">I", 0), "FrameBound"),
            (struct.pack(">I", MAX_FRAME_BYTES + 1), "FrameBound"),
            (struct.pack(">I", 4) + b"{}", "HostIoFailure"),
            (b"\x00\x00", "HostIoFailure"),
        )
        for data, expected_code in cases:
            read_descriptor, write_descriptor = os.pipe()
            os.write(write_descriptor, data)
            os.close(write_descriptor)
            try:
                with self.assertRaises(FixtureError) as raised:
                    _read_response(read_descriptor, time.monotonic() + 1.0)
                self.assertEqual(raised.exception.code, expected_code)
            finally:
                os.close(read_descriptor)

        read_descriptor, write_descriptor = os.pipe()
        try:
            with self.assertRaises(FixtureError) as raised:
                _read_response(read_descriptor, time.monotonic() + 0.01)
            self.assertEqual(raised.exception.code, "HostTimeout")
        finally:
            os.close(read_descriptor)
            os.close(write_descriptor)

    def test_exact_response_validation_rejects_envelope_and_projection_drift(self) -> None:
        fixture = expected_fixture()
        cases = []

        wrong_id = expected_response_for_step(fixture["steps"][0])
        wrong_id["request_id"] = 2
        cases.append((fixture["steps"][0], wrong_id))

        extra = expected_response_for_step(fixture["steps"][1])
        extra["extra"] = True
        cases.append((fixture["steps"][1], extra))

        wrong_room = expected_response_for_step(fixture["steps"][3])
        wrong_room["result"]["rooms"][0]["unread_count"] = 6
        cases.append((fixture["steps"][3], wrong_room))

        permissive = expected_response_for_step(fixture["steps"][4])
        permissive = {
            "ok": True,
            "protocol": permissive["protocol"],
            "request_id": permissive["request_id"],
            "result": {},
            "version": permissive["version"],
        }
        cases.append((fixture["steps"][4], permissive))

        leaked_lock = expected_response_for_step(fixture["steps"][7])
        leaked_lock["result"]["timeline"] = []
        cases.append((fixture["steps"][7], leaked_lock))

        for step, response in cases:
            with self.subTest(sequence=step["sequence"]):
                with self.assertRaises(FixtureError) as raised:
                    validate_response(step, response)
                self.assertEqual(raised.exception.code, "ResponseMismatch")

    def test_response_validation_rejects_boolean_integer_type_confusion(self) -> None:
        fixture = expected_fixture()
        cases = []

        numeric_ok = expected_response_for_step(fixture["steps"][0])
        numeric_ok["ok"] = 1
        cases.append((fixture["steps"][0], numeric_ok))

        boolean_version = expected_response_for_step(fixture["steps"][0])
        boolean_version["version"]["major"] = True
        cases.append((fixture["steps"][0], boolean_version))

        numeric_enabled = expected_response_for_step(fixture["steps"][3])
        numeric_enabled["result"]["contributions"][0]["enabled"] = 0
        cases.append((fixture["steps"][3], numeric_enabled))

        numeric_denial = expected_response_for_step(fixture["steps"][4])
        numeric_denial["ok"] = 0
        cases.append((fixture["steps"][4], numeric_denial))

        for step, response in cases:
            with self.subTest(sequence=step["sequence"], response=response):
                with self.assertRaises(FixtureError) as raised:
                    validate_response(step, response)
                self.assertEqual(raised.exception.code, "ResponseMismatch")

    def test_public_runner_accepts_only_the_core_host_argument(self) -> None:
        with self.assertRaises(TypeError):
            run_fixture("/not-used", expected_fixture(), "0" * 64)  # type: ignore[call-arg]

    def test_cli_argument_failure_is_canonical_stdout_only(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = main(["--core-host", "relative-host"])
        self.assertEqual(result, 1)
        self.assertEqual(stderr.getvalue(), "")
        encoded = stdout.getvalue().encode("ascii")
        report = strict_json_loads(encoded)
        self.assertEqual(encoded, canonical_json_line(report))
        self.assertEqual(report["error"], {"code": "InvalidHostPath"})
        self.assertFalse(report["passed"])

    def test_host_path_must_be_the_exact_canonical_nonsymlink_executable(self) -> None:
        executable = Path(sys.executable).resolve(strict=True)
        self.assertEqual(_validate_host_path(str(executable)), executable)

        noncanonical = executable.parent / ".." / executable.parent.name / executable.name
        self.assertNotEqual(noncanonical, executable)
        with self.assertRaises(FixtureError) as raised:
            _validate_host_path(str(noncanonical))
        self.assertEqual(raised.exception.code, "InvalidHostPath")

        with tempfile.TemporaryDirectory() as temporary_directory:
            link = Path(temporary_directory) / "host-link"
            link.symlink_to(executable)
            with self.assertRaises(FixtureError) as raised:
                _validate_host_path(str(link))
            self.assertEqual(raised.exception.code, "InvalidHostPath")


if __name__ == "__main__":
    unittest.main()
