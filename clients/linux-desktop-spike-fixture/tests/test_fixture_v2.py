from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import struct
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wobbegong_linux_fixture import protocol_v2
from wobbegong_linux_fixture.protocol import (
    MAX_FRAME_BYTES,
    FixtureError,
    canonical_json_line,
)
from wobbegong_linux_fixture.protocol_v2 import (
    PROTOCOL_V2_ID,
    PROTOCOL_V2_VERSION,
    REPORT_V2_ID,
    expected_fixture_v2,
    expected_v2_response_for_step,
    load_committed_fixture_v2,
    load_fixture_v2_bytes,
    request_for_v2_step,
    validate_v2_response,
)
from wobbegong_linux_fixture.runner import _read_response
from wobbegong_linux_fixture.runner_v2 import main_v2, run_fixture_v2


V1_SHA256 = "ba4628a8f2d8d08f453f0615e2a32686627baf6276be84c5d68faa93c98ed41a"
V2_SHA256 = "953b7b604d1c757927feffcdb231b7027361b91615dcb4c08ffa044609f61cb3"


class RoomBrowsingFixtureV2Tests(unittest.TestCase):
    def test_v1_bytes_remain_frozen_and_v2_is_canonical_ordered(self) -> None:
        root = Path(__file__).resolve().parents[1]
        import hashlib

        self.assertEqual(
            hashlib.sha256((root / "fixture.v1.json").read_bytes()).hexdigest(),
            V1_SHA256,
        )
        fixture, digest = load_committed_fixture_v2()
        self.assertEqual(digest, V2_SHA256)
        self.assertEqual(fixture, expected_fixture_v2())
        self.assertEqual([step["sequence"] for step in fixture["steps"]], list(range(1, 15)))
        self.assertEqual(
            [step["operation"] for step in fixture["steps"]],
            [
                "get_status",
                "create_profile",
                "approve_second_device",
                "unlock_profile",
                "select_room",
                "timeline_page",
                "timeline_page",
                "search_room",
                "mark_room_read",
                "verify_contribution_disabled",
                "verify_contribution_disabled",
                "verify_contribution_disabled",
                "lock_profile",
                "timeline_page",
            ],
        )

    def test_exact_room_pages_search_unread_and_post_lock_denial(self) -> None:
        steps = expected_fixture_v2()["steps"]
        self.assertEqual(steps[4]["arguments"], {"room": "synthetic-general"})
        self.assertEqual(
            steps[4]["expect"]["result"]["selected_room"],
            {
                "selector": "synthetic-general",
                "title": "Synthetic general",
                "unread_count": 5,
            },
        )
        for index, start in ((5, 0), (6, 64)):
            page = steps[index]["expect"]["result"]["page"]
            self.assertEqual(steps[index]["arguments"], {"count": 64, "start": start})
            self.assertEqual(
                [item["ordinal"] for item in page["items"]],
                list(range(start, start + 64)),
            )
            self.assertEqual(page["next_start"], start + 64)
            self.assertEqual(page["total_items"], 10_000)
            self.assertTrue(page["has_more"])
        search = steps[7]["expect"]["result"]["search"]
        self.assertEqual([item["ordinal"] for item in search["items"]], list(range(1, 59, 3)))
        self.assertTrue(search["truncated"])
        self.assertTrue(all(item["kind"] == "attachment" for item in search["items"]))
        unread = steps[8]["expect"]["result"]["unread"]
        self.assertEqual(unread["total_unread"], 2)
        self.assertEqual([room["unread_count"] for room in unread["rooms"]], [0, 2, 0])
        self.assertEqual(
            steps[13]["expect"],
            {"error": {"code": "ProfileLocked"}, "ok": False},
        )

    def test_v2_request_envelope_is_fixed_and_not_caller_selectable(self) -> None:
        request = request_for_v2_step(expected_fixture_v2()["steps"][4])
        self.assertEqual(
            request,
            {
                "arguments": {"room": "synthetic-general"},
                "operation": "select_room",
                "protocol": PROTOCOL_V2_ID,
                "request_id": 5,
                "version": PROTOCOL_V2_VERSION,
            },
        )
        with self.assertRaises(TypeError):
            run_fixture_v2("/not-used", expected_fixture_v2())  # type: ignore[call-arg]

    def test_room_page_search_unread_redaction_and_moratorium_mutations_fail(self) -> None:
        fixture = expected_fixture_v2()
        mutations: list[dict[str, Any]] = []

        def mutated() -> dict[str, Any]:
            return copy.deepcopy(fixture)

        wrong_room = mutated()
        wrong_room["steps"][4]["arguments"]["room"] = "synthetic-diagnostics"
        mutations.append(wrong_room)

        boolean_count = mutated()
        boolean_count["steps"][5]["arguments"]["count"] = True
        mutations.append(boolean_count)

        for value in (0, 65):
            invalid_count = mutated()
            invalid_count["steps"][5]["arguments"]["count"] = value
            mutations.append(invalid_count)

        wrong_start = mutated()
        wrong_start["steps"][6]["arguments"]["start"] = 10_000
        mutations.append(wrong_start)

        wrong_page = mutated()
        wrong_page["steps"][6]["expect"]["result"]["page"]["items"][0][
            "ordinal"
        ] = 63
        mutations.append(wrong_page)

        wrong_search = mutated()
        wrong_search["steps"][7]["expect"]["result"]["search"]["items"][0][
            "kind"
        ] = "status"
        mutations.append(wrong_search)

        wrong_term = mutated()
        wrong_term["steps"][7]["arguments"]["term"] = "not-a-fixture-term"
        mutations.append(wrong_term)

        for value in (0, 21):
            invalid_maximum = mutated()
            invalid_maximum["steps"][7]["arguments"]["maximum_results"] = value
            mutations.append(invalid_maximum)

        wrong_unread = mutated()
        wrong_unread["steps"][8]["expect"]["result"]["unread"][
            "total_unread"
        ] = 7
        mutations.append(wrong_unread)

        weakened = mutated()
        weakened["steps"][9]["expect"]["error"]["moratorium"] = "economic"
        mutations.append(weakened)

        leaked_lock = mutated()
        leaked_lock["steps"][12]["expect"]["result"]["timeline"] = []
        mutations.append(leaked_lock)

        post_lock_success = mutated()
        post_lock_success["steps"][13]["expect"] = {
            "ok": True,
            "result": {"page": {}},
        }
        mutations.append(post_lock_success)

        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(FixtureError) as raised:
                    load_fixture_v2_bytes(canonical_json_line(mutation))
                self.assertEqual(raised.exception.code, "FixtureMismatch")

    def test_noncanonical_and_duplicate_v2_fixture_bytes_fail(self) -> None:
        fixture = expected_fixture_v2()
        pretty = (json.dumps(fixture, indent=2, sort_keys=True) + "\n").encode()
        with self.assertRaises(FixtureError) as raised:
            load_fixture_v2_bytes(pretty)
        self.assertEqual(raised.exception.code, "NoncanonicalFixture")

        duplicate = canonical_json_line(fixture).replace(
            b'{"bounds":', b'{"fixture_id":"duplicate","bounds":', 1
        )
        with self.assertRaises(FixtureError) as raised:
            load_fixture_v2_bytes(duplicate)
        self.assertEqual(raised.exception.code, "InvalidJson")

    def test_committed_v2_read_is_bounded_regular_single_link_and_nofollow(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            oversized = root / "oversized.json"
            oversized.write_bytes(b"x" * (MAX_FRAME_BYTES + 1))
            link = root / "fixture-link.json"
            link.symlink_to(oversized)
            second_link = root / "second-link.json"
            ordinary = root / "ordinary.json"
            ordinary.write_bytes(canonical_json_line(expected_fixture_v2()))
            second_link.hardlink_to(ordinary)

            for candidate in (oversized, link, root, ordinary):
                with self.subTest(candidate=candidate):
                    with patch.object(protocol_v2, "_FIXTURE_V2_PATH", candidate):
                        with self.assertRaises(FixtureError) as raised:
                            load_committed_fixture_v2()
                    self.assertEqual(raised.exception.code, "FixtureUnavailable")

    def test_v2_response_validation_rejects_shape_and_typed_drift(self) -> None:
        steps = expected_fixture_v2()["steps"]
        cases: list[tuple[dict[str, object], dict[str, object]]] = []

        wrong_id = expected_v2_response_for_step(steps[4])
        wrong_id["request_id"] = 6
        cases.append((steps[4], wrong_id))

        boolean_ordinal = expected_v2_response_for_step(steps[5])
        boolean_ordinal["result"]["page"]["items"][0]["ordinal"] = False
        cases.append((steps[5], boolean_ordinal))

        oversized_page = expected_v2_response_for_step(steps[5])
        oversized_page["result"]["page"]["items"].append(
            copy.deepcopy(oversized_page["result"]["page"]["items"][0])
        )
        cases.append((steps[5], oversized_page))

        wrong_search_type = expected_v2_response_for_step(steps[7])
        wrong_search_type["result"]["search"]["truncated"] = 1
        cases.append((steps[7], wrong_search_type))

        leaked_post_lock = expected_v2_response_for_step(steps[13])
        leaked_post_lock["result"] = {"page": {}}
        cases.append((steps[13], leaked_post_lock))

        for step, response in cases:
            with self.subTest(sequence=step["sequence"]):
                with self.assertRaises(FixtureError) as raised:
                    validate_v2_response(step, response)
                self.assertEqual(raised.exception.code, "ResponseMismatch")

    def test_v2_hostile_frames_fail_before_response_validation(self) -> None:
        cases = (
            (struct.pack(">I", 0), "FrameBound"),
            (struct.pack(">I", MAX_FRAME_BYTES + 1), "FrameBound"),
            (struct.pack(">I", 5) + b"{}", "HostIoFailure"),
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

    def test_v2_cli_argument_failure_is_canonical_stdout_only(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = main_v2(["--fixture", "attacker.json"])
        self.assertEqual(result, 1)
        self.assertEqual(stderr.getvalue(), "")
        encoded = stdout.getvalue().encode("ascii")
        self.assertEqual(encoded, canonical_json_line(json.loads(encoded)))
        self.assertEqual(json.loads(encoded)["report_id"], REPORT_V2_ID)
        self.assertEqual(json.loads(encoded)["error"], {"code": "InvalidArguments"})


if __name__ == "__main__":
    unittest.main()
