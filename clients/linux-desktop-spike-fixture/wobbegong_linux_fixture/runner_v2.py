"""Isolated runner for the committed synthetic room-browsing v2 fixture."""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from typing import Any

from .protocol import FixtureError
from .protocol_v2 import (
    FIXTURE_V2_ID,
    FIXTURE_V2_VERSION,
    REPORT_V2_ID,
    load_committed_fixture_v2,
    request_for_v2_step,
    validate_v2_response,
)
from .runner import _emit, _run_loaded_fixture


def _success_report_v2(
    fixture: Mapping[str, Any],
    fixture_sha256: str,
    *,
    host_sha256: str,
    spawn_ns: int,
    startup_ns: int,
    step_observations: list[dict[str, Any]],
    total_ns: int,
) -> dict[str, Any]:
    return {
        "fixture": {
            "id": FIXTURE_V2_ID,
            "sha256": fixture_sha256,
            "version": dict(FIXTURE_V2_VERSION),
        },
        "host_artifact": {
            "path_included": False,
            "sha256": host_sha256,
        },
        "host_path_included": False,
        "moratoria": fixture["moratoria"],
        "nonclaims": fixture["nonclaims"],
        "observations": {
            "clock": "python_perf_counter_ns_monotonic",
            "spawn_ns": spawn_ns,
            "startup_to_first_response_ns": startup_ns,
            "steps": step_observations,
            "timings_are_observations_not_thresholds": True,
            "total_ns": total_ns,
        },
        "passed": True,
        "report_id": REPORT_V2_ID,
    }


def run_fixture_v2(core_host: str) -> dict[str, Any]:
    """Load and execute only the exact committed v2 room transcript."""

    fixture, fixture_sha256 = load_committed_fixture_v2()
    return _run_loaded_fixture(
        core_host,
        fixture,
        fixture_sha256,
        host_argument="--stdio-protocol-v2",
        request_builder=request_for_v2_step,
        response_validator=validate_v2_response,
        report_builder=_success_report_v2,
    )


def _failure_report_v2(code: str) -> dict[str, Any]:
    return {
        "error": {"code": code},
        "passed": False,
        "report_id": REPORT_V2_ID,
    }


def main_v2(arguments: Sequence[str] | None = None) -> int:
    """Run the fixed v2 CLI without caller-controlled transcript inputs."""

    argv = list(sys.argv[1:] if arguments is None else arguments)
    try:
        if len(argv) != 2 or argv[0] != "--core-host":
            raise FixtureError("InvalidArguments")
        report = run_fixture_v2(argv[1])
    except FixtureError as error:
        _emit(_failure_report_v2(error.code))
        return 1
    except KeyboardInterrupt:
        _emit(_failure_report_v2("Interrupted"))
        return 1
    except Exception:
        _emit(_failure_report_v2("InternalFailure"))
        return 1
    return 0 if _emit(report) else 1
