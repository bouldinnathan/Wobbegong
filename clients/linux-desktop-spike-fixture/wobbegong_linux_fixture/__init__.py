"""Dependency-free experimental Linux desktop fixture harness."""

from .protocol import FIXTURE_ID, REPORT_ID, FixtureError
from .runner import run_fixture

__all__ = ["FIXTURE_ID", "REPORT_ID", "FixtureError", "run_fixture"]
