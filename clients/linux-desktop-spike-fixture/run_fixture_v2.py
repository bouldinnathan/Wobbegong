#!/usr/bin/python3 -I
"""Isolated entry point for the fixed Linux room-browsing v2 runner."""

from __future__ import annotations

import sys
from pathlib import Path


_ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(_ROOT))

from wobbegong_linux_fixture.runner_v2 import main_v2  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main_v2())
