from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wobbegong_linux_fixture import protocol_v3
from wobbegong_linux_fixture.protocol import (
    MAX_FRAME_BYTES,
    FixtureError,
    canonical_json_line,
)
from wobbegong_linux_fixture.protocol_v3 import (
    PROTOCOL_V3_ID,
    PROTOCOL_V3_VERSION,
    REPORT_V3_ID,
    expected_fixture_v3,
    expected_v3_response_for_step,
    load_committed_fixture_v3,
    load_fixture_v3_bytes,
    request_for_v3_step,
    validate_v3_response,
)
from wobbegong_linux_fixture.runner_v3 import main_v3, run_fixture_v3


V1_SHA256 = "ba4628a8f2d8d08f453f0615e2a32686627baf6276be84c5d68faa93c98ed41a"
V2_SHA256 = "953b7b604d1c757927feffcdb231b7027361b91615dcb4c08ffa044609f61cb3"
V3_SHA256 = "c28646841cfd0a430bf1d5887a3ab9b028f5af6a6d4d399a485c1cdf2b9bea94"


class ComposerAttachmentFixtureV3Tests(unittest.TestCase):
    def test_v1_v2_bytes_remain_frozen_and_v3_is_canonical_ordered(self) -> None:
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(
            hashlib.sha256((root / "fixture.v1.json").read_bytes()).hexdigest(),
            V1_SHA256,
        )
        self.assertEqual(
            hashlib.sha256((root / "fixture.v2.json").read_bytes()).hexdigest(),
            V2_SHA256,
        )
        fixture, digest = load_committed_fixture_v3()
        self.assertEqual(digest, V3_SHA256)
        self.assertEqual(fixture, expected_fixture_v3())
        self.assertEqual(
            [step["sequence"] for step in fixture["steps"]], list(range(1, 37))
        )
        self.assertEqual(fixture["moratoria"]["wire_denial"], "both")
        self.assertIn("real_attachment_io_or_transfer", fixture["nonclaims"])
        self.assertIn("real_message_composition_or_send", fixture["nonclaims"])

    def test_exact_cancel_failure_retry_ready_and_redaction_sequence(self) -> None:
        steps = expected_fixture_v3()["steps"]
        composer = steps[5]["result"]["composer"]
        self.assertEqual(composer["template"], "accessibility-check")
        self.assertEqual(len(composer["attachments"]), 2)
        self.assertEqual(steps[7]["result"]["attachment"]["state"], {
            "progress_basis_points": 2_500,
            "status": "in-progress",
        })
        self.assertEqual(steps[9]["result"]["attachment"]["state"], {
            "reason": "user",
            "status": "cancelled",
        })
        self.assertEqual(
            [steps[index]["result"]["attachment"]["state"]["status"] for index in range(13, 17)],
            ["in-progress", "in-progress", "in-progress", "failed"],
        )
        self.assertEqual(
            steps[16]["result"]["attachment"]["state"],
            {
                "code": "synthetic-transient",
                "retryable": True,
                "status": "failed",
            },
        )
        self.assertEqual(steps[18]["result"]["attachment"]["state"], {"status": "queued"})
        self.assertEqual(steps[23]["result"]["attachment"]["state"], {"status": "ready"})
        self.assertEqual(steps[29]["error"], {"code": "ProfileLocked"})
        self.assertEqual(steps[32]["error"], {"code": "RoomSelectionRequired"})
        self.assertEqual(steps[34]["error"], {"code": "AttachmentRequestRequired"})

    def test_v3_request_envelope_and_runner_are_not_caller_selectable(self) -> None:
        request = request_for_v3_step(expected_fixture_v3()["steps"][5])
        self.assertEqual(
            request,
            {
                "arguments": {
                    "attachments": [
                        "synthetic-image-metadata",
                        "synthetic-document-metadata",
                    ],
                    "template": "accessibility-check",
                },
                "operation": "composer_preview",
                "protocol": PROTOCOL_V3_ID,
                "request_id": 6,
                "version": PROTOCOL_V3_VERSION,
            },
        )
        with self.assertRaises(TypeError):
            run_fixture_v3("/not-used", expected_fixture_v3())  # type: ignore[call-arg]

    def test_open_inputs_lifecycle_drift_and_weakened_moratoria_fail(self) -> None:
        fixture = expected_fixture_v3()
        mutations: list[dict[str, Any]] = []

        def mutated() -> dict[str, Any]:
            return copy.deepcopy(fixture)

        arbitrary_body = mutated()
        arbitrary_body["steps"][5]["arguments"]["body"] = "caller text"
        mutations.append(arbitrary_body)

        arbitrary_path = mutated()
        arbitrary_path["steps"][6]["arguments"]["path"] = "/tmp/private"
        mutations.append(arbitrary_path)

        oversized = mutated()
        oversized["steps"][5]["arguments"]["attachments"] = [
            "synthetic-image-metadata"
        ] * 5
        mutations.append(oversized)

        unknown_template = mutated()
        unknown_template["steps"][5]["arguments"]["template"] = "caller-template"
        mutations.append(unknown_template)

        boolean_progress = mutated()
        boolean_progress["steps"][7]["result"]["attachment"]["state"][
            "progress_basis_points"
        ] = True
        mutations.append(boolean_progress)

        fake_success = mutated()
        fake_success["steps"][16]["result"]["attachment"]["state"] = {
            "status": "ready"
        }
        mutations.append(fake_success)

        weakened = mutated()
        weakened["steps"][25]["error"]["moratorium"] = "economic"
        mutations.append(weakened)

        post_lock_leak = mutated()
        post_lock_leak["steps"][29]["ok"] = True
        post_lock_leak["steps"][29]["result"] = {
            "attachment": copy.deepcopy(
                fixture["steps"][24]["result"]["attachment"]
            )
        }
        del post_lock_leak["steps"][29]["error"]
        mutations.append(post_lock_leak)

        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(FixtureError) as raised:
                    load_fixture_v3_bytes(canonical_json_line(mutation))
                self.assertEqual(raised.exception.code, "FixtureMismatch")

    def test_noncanonical_duplicate_and_unbounded_v3_fixture_bytes_fail(self) -> None:
        fixture = expected_fixture_v3()
        pretty = (json.dumps(fixture, indent=2, sort_keys=True) + "\n").encode()
        with self.assertRaises(FixtureError) as raised:
            load_fixture_v3_bytes(pretty)
        self.assertEqual(raised.exception.code, "NoncanonicalFixture")

        duplicate = canonical_json_line(fixture).replace(
            b'{"bounds":', b'{"fixture_id":"duplicate","bounds":', 1
        )
        with self.assertRaises(FixtureError) as raised:
            load_fixture_v3_bytes(duplicate)
        self.assertEqual(raised.exception.code, "InvalidJson")

        with self.assertRaises(FixtureError) as raised:
            load_fixture_v3_bytes(b"x" * (MAX_FRAME_BYTES + 1))
        self.assertEqual(raised.exception.code, "InvalidJson")

    def test_committed_v3_read_is_bounded_regular_single_link_and_nofollow(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            oversized = root / "oversized.json"
            oversized.write_bytes(b"x" * (MAX_FRAME_BYTES + 1))
            link = root / "fixture-link.json"
            link.symlink_to(oversized)
            ordinary = root / "ordinary.json"
            ordinary.write_bytes(canonical_json_line(expected_fixture_v3()))
            second_link = root / "second-link.json"
            second_link.hardlink_to(ordinary)

            for candidate in (oversized, link, root, ordinary):
                with self.subTest(candidate=candidate):
                    with patch.object(protocol_v3, "_FIXTURE_V3_PATH", candidate):
                        with self.assertRaises(FixtureError) as raised:
                            load_committed_fixture_v3()
                    self.assertEqual(raised.exception.code, "FixtureUnavailable")

    def test_v3_response_validation_rejects_typed_and_terminal_drift(self) -> None:
        steps = expected_fixture_v3()["steps"]
        cases: list[tuple[dict[str, Any], dict[str, Any]]] = []

        wrong_protocol = expected_v3_response_for_step(steps[5])
        wrong_protocol["protocol"] = "org.wobbegong.client-core-stdio/v2"
        cases.append((steps[5], wrong_protocol))

        wrong_size = expected_v3_response_for_step(steps[6])
        wrong_size["result"]["attachment"]["declared_size_bytes"] = 1
        cases.append((steps[6], wrong_size))

        wrong_progress = expected_v3_response_for_step(steps[7])
        wrong_progress["result"]["attachment"]["state"][
            "progress_basis_points"
        ] = 2_501
        cases.append((steps[7], wrong_progress))

        retryable_drift = expected_v3_response_for_step(steps[16])
        retryable_drift["result"]["attachment"]["state"]["retryable"] = False
        cases.append((steps[16], retryable_drift))

        leaked_post_lock = expected_v3_response_for_step(steps[29])
        leaked_post_lock["result"] = {"attachment": {}}
        cases.append((steps[29], leaked_post_lock))

        for step, response in cases:
            with self.subTest(sequence=step["sequence"]):
                with self.assertRaises(FixtureError) as raised:
                    validate_v3_response(step, response)
                self.assertEqual(raised.exception.code, "ResponseMismatch")

    def test_v3_cli_argument_failure_is_canonical_stdout_only(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = main_v3(["--fixture", "attacker.json"])
        self.assertEqual(result, 1)
        self.assertEqual(stderr.getvalue(), "")
        encoded = stdout.getvalue().encode("ascii")
        self.assertEqual(encoded, canonical_json_line(json.loads(encoded)))
        self.assertEqual(json.loads(encoded)["report_id"], REPORT_V3_ID)
        self.assertEqual(json.loads(encoded)["error"], {"code": "InvalidArguments"})


if __name__ == "__main__":
    unittest.main()
