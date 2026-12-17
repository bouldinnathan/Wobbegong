#!/usr/bin/env python3
"""Entry point for the fixed synthetic response-view v4 runner."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wobbegong_linux_fixture.runner_v4 import main_v4  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main_v4())
