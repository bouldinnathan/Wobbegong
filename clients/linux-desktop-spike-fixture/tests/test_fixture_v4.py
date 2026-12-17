from __future__ import annotations

import copy
import hashlib
import unittest

from wobbegong_linux_fixture.protocol import FixtureError, canonical_json_line, strict_json_loads
from wobbegong_linux_fixture.protocol_v4 import (
    FIXTURE_V4_ID, NONCLAIMS_V4, PROTOCOL_V4_ID, PROTOCOL_V4_VERSION,
    expected_fixture_v4, expected_v4_response_for_step, load_fixed_fixture_v4,
    load_fixture_v4_bytes, request_for_v4_step, validate_v4_response,
)


class ResponseViewFixtureV4Tests(unittest.TestCase):
    def test_trace_is_fixed_bounded_and_has_required_cases(self) -> None:
        fixture, digest = load_fixed_fixture_v4()
        self.assertEqual(fixture, expected_fixture_v4())
        self.assertEqual(len(fixture["steps"]), 88)
        self.assertLess(len(fixture["steps"]), 100)
        self.assertEqual([step["sequence"] for step in fixture["steps"]], list(range(1, 89)))
        self.assertEqual(fixture["protocol"]["protocol_id"], PROTOCOL_V4_ID)
        self.assertEqual(fixture["fixture_id"], FIXTURE_V4_ID)
        self.assertIn("secure_ipc_or_global_reference_uniqueness", NONCLAIMS_V4)
        self.assertIn("native_lifecycle_join", NONCLAIMS_V4)
        self.assertEqual(digest, hashlib.sha256(canonical_json_line(fixture)).hexdigest())

    def test_envelopes_and_generation_are_exact(self) -> None:
        fixture = expected_fixture_v4()
        generations = []
        generation = 1
        for step in fixture["steps"]:
            if step["operation"] in {"unlock_profile", "lock_profile", "select_room",
                                      "start_attachment", "advance_attachment",
                                      "cancel_attachment", "retry_attachment", "invalidate_views"}:
                generation += 1
            request = request_for_v4_step(step)
            self.assertEqual(set(request), {"arguments", "operation", "protocol", "request_id", "version"})
            self.assertEqual(request["protocol"], PROTOCOL_V4_ID)
            self.assertEqual(request["version"], PROTOCOL_V4_VERSION)
            response = expected_v4_response_for_step(step, generation)
            validate_v4_response(step, response)
            generations.append(response["view_generation"])
        self.assertGreater(max(generations), 8)

    def test_mutation_of_trace_or_protocol_is_refused(self) -> None:
        fixture = expected_fixture_v4()
        mutated = copy.deepcopy(fixture)
        mutated["steps"][7]["arguments"]["extra"] = True
        with self.assertRaisesRegex(FixtureError, "FixtureMismatch"):
            load_fixture_v4_bytes(canonical_json_line(mutated))
        with self.assertRaisesRegex(FixtureError, "NoncanonicalFixture"):
            load_fixture_v4_bytes((canonical_json_line(fixture) + b" "))
        self.assertEqual(strict_json_loads(canonical_json_line(fixture)), fixture)

    def test_view_cases_have_fixed_codes_and_no_payload_in_errors(self) -> None:
        steps = expected_fixture_v4()["steps"]
        self.assertIn({"code": "StaleView"}, [step.get("error") for step in steps])
        self.assertIn({"code": "ViewCapacityExceeded"}, [step.get("error") for step in steps])
        for step in steps:
            if not step["ok"]:
                self.assertEqual(set(step["error"]), {"code"} if step["operation"] != "verify_contribution_disabled" else {"code", "moratorium"})

    def test_response_version_generation_and_shape_drift_is_rejected(self) -> None:
        step = next(step for step in expected_fixture_v4()["steps"]
                    if step["operation"] == "capture_attachment_view" and step["ok"])
        generation = 1 + sum(
            prior["operation"] in {
                "unlock_profile", "lock_profile", "select_room", "start_attachment",
                "advance_attachment", "cancel_attachment", "retry_attachment", "invalidate_views",
            }
            for prior in expected_fixture_v4()["steps"] if prior["sequence"] <= step["sequence"]
        )
        expected = expected_v4_response_for_step(step, generation)
        validate_v4_response(step, expected)
        for key, value in (("protocol", "org.wobbegong.client-core-stdio/v3"),
                           ("version", {"major": 3, "minor": 0}),
                           ("view_generation", 2),
                           ("unexpected", True)):
            with self.subTest(key=key):
                altered = copy.deepcopy(expected)
                altered[key] = value
                with self.assertRaises(FixtureError):
                    validate_v4_response(step, altered)

    def test_request_builder_returns_isolated_exact_envelope(self) -> None:
        step = expected_fixture_v4()["steps"][7]
        request = request_for_v4_step(step)
        request["arguments"]["script"] = "caller input"
        self.assertNotEqual(request, request_for_v4_step(step))
        self.assertEqual(set(request_for_v4_step(step)),
                         {"arguments", "operation", "protocol", "request_id", "version"})


if __name__ == "__main__":
    unittest.main()
