#!/usr/bin/env python3
"""Internal count-only unittest loader; never executes test cases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import unittest


def main() -> None:
    output = Path(sys.argv[1])
    # Match python -m unittest's import path, including for callers outside the
    # repository. TestProgram preserves its normal .py-to-module conversion.
    sys.path.insert(0, os.getcwd())

    class Counter:
        def run(self, suite):
            output.write_text(json.dumps({"tests": suite.countTestCases()}), encoding="utf-8")
            return unittest.TestResult()

    unittest.main(module=None, argv=["unittest", sys.argv[2]],
                  testRunner=Counter(), exit=False)


if __name__ == "__main__":
    main()
