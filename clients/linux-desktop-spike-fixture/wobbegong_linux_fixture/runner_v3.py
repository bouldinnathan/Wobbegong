"""Isolated runner for the committed synthetic composer/attachment v3 fixture."""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from typing import Any

from .protocol import FixtureError
from .protocol_v3 import (
    FIXTURE_V3_ID,
    FIXTURE_V3_VERSION,
    REPORT_V3_ID,
    load_committed_fixture_v3,
    request_for_v3_step,
    validate_v3_response,
)
from .runner import _emit, _run_loaded_fixture


def _success_report_v3(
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
            "id": FIXTURE_V3_ID,
            "sha256": fixture_sha256,
            "version": dict(FIXTURE_V3_VERSION),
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
        "report_id": REPORT_V3_ID,
    }


def run_fixture_v3(core_host: str) -> dict[str, Any]:
    """Load and execute only the exact committed v3 composer transcript."""

    fixture, fixture_sha256 = load_committed_fixture_v3()
    return _run_loaded_fixture(
        core_host,
        fixture,
        fixture_sha256,
        host_argument="--stdio-protocol-v3",
        request_builder=request_for_v3_step,
        response_validator=validate_v3_response,
        report_builder=_success_report_v3,
    )


def _failure_report_v3(code: str) -> dict[str, Any]:
    return {
        "error": {"code": code},
        "passed": False,
        "report_id": REPORT_V3_ID,
    }


def main_v3(arguments: Sequence[str] | None = None) -> int:
    """Run the fixed v3 CLI without caller-controlled transcript inputs."""

    argv = list(sys.argv[1:] if arguments is None else arguments)
    try:
        if len(argv) != 2 or argv[0] != "--core-host":
            raise FixtureError("InvalidArguments")
        report = run_fixture_v3(argv[1])
    except FixtureError as error:
        _emit(_failure_report_v3(error.code))
        return 1
    except KeyboardInterrupt:
        _emit(_failure_report_v3("Interrupted"))
        return 1
    except Exception:
        _emit(_failure_report_v3("InternalFailure"))
        return 1
    return 0 if _emit(report) else 1
