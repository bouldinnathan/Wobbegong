"""Isolated runner for the synthetic response-view v4 trace."""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from typing import Any

from .protocol import FixtureError
from .protocol_v4 import (
    FIXTURE_V4_ID, FIXTURE_V4_VERSION, NONCLAIMS_V4,
    REPORT_V4_ID, load_fixed_fixture_v4, request_for_v4_step,
    validate_v4_response,
)
from .runner import _emit, _run_loaded_fixture


def _report(fixture: Mapping[str, Any], digest: str, *, host_sha256: str,
            spawn_ns: int, startup_ns: int, step_observations: list[dict[str, Any]],
            total_ns: int) -> dict[str, Any]:
    return {
        "fixture": {"id": FIXTURE_V4_ID, "sha256": digest,
                    "version": dict(FIXTURE_V4_VERSION)},
        "host_artifact": {"path_included": False, "sha256": host_sha256},
        "host_path_included": False,
        "moratoria": fixture["moratoria"], "nonclaims": list(NONCLAIMS_V4),
        "observations": {"clock": "python_perf_counter_ns_monotonic",
                          "spawn_ns": spawn_ns,
                          "startup_to_first_response_ns": startup_ns,
                          "steps": step_observations,
                          "timings_are_observations_not_thresholds": True,
                          "total_ns": total_ns},
        "passed": True, "report_id": REPORT_V4_ID,
    }


def run_fixture_v4(core_host: str) -> dict[str, Any]:
    fixture, digest = load_fixed_fixture_v4()
    return _run_loaded_fixture(
        core_host, fixture, digest, host_argument="--stdio-protocol-v4",
        request_builder=request_for_v4_step, response_validator=validate_v4_response,
        report_builder=_report,
    )


def main_v4(arguments: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if arguments is None else arguments)
    try:
        if len(argv) != 2 or argv[0] != "--core-host":
            raise FixtureError("InvalidArguments")
        report = run_fixture_v4(argv[1])
    except FixtureError as error:
        _emit({"error": {"code": error.code}, "passed": False,
               "report_id": REPORT_V4_ID})
        return 1
    except KeyboardInterrupt:
        _emit({"error": {"code": "Interrupted"}, "passed": False,
               "report_id": REPORT_V4_ID})
        return 1
    except Exception:
        _emit({"error": {"code": "InternalFailure"}, "passed": False,
               "report_id": REPORT_V4_ID})
        return 1
    return 0 if _emit(report) else 1
