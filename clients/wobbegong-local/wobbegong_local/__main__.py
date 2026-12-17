"""Canonical module entry point for Wobbegong Local."""

import sys

if sys.version_info < (3, 10):
    raise SystemExit("Wobbegong Local requires Python 3.10 or newer.")

from .server import main


if __name__ == "__main__":
    raise SystemExit(main())
