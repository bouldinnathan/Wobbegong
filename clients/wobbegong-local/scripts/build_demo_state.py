#!/usr/bin/env python3
"""Regenerate the file-open demo projection from the canonical seed."""

from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve(strict=True).parent.parent
sys.path.insert(0, str(ROOT))

from wobbegong_local.demo import demo_state  # noqa: E402


def main() -> int:
    payload = json.dumps(
        demo_state(),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    target = ROOT / "web" / "demo-state.js"
    target.write_text(
        '"use strict";\nwindow.WOBBEGONG_DEMO_STATE = ' + payload + ";\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
