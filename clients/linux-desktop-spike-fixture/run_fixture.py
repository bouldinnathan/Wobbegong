#!/usr/bin/python3 -I
"""Isolated entry point for the experimental Linux fixture runner."""

from __future__ import annotations

import sys
from pathlib import Path


_ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(_ROOT))

from wobbegong_linux_fixture.runner import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
