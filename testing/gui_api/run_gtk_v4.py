#!/usr/bin/env python3
"""Explicit source-only synthetic GTK v4 launcher; no production enable path."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(description="Synthetic GTK v4 GUI test API only")
    parser.add_argument("--allow-synthetic-ui", action="store_true", required=True)
    parser.add_argument("--core-host", required=True)
    parser.add_argument("--gui-api-version", type=int, choices=(1, 2), default=1)
    args = parser.parse_args(argv)
    if (not Path(args.core_host).is_absolute() or "\x00" in args.core_host
            or len(args.core_host.encode("utf-8")) > 4_096):
        parser.error("--core-host must be an explicit bounded absolute path")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "clients" / "linux-gtk4-spike"))
    try:
        from wobbegong_linux_spike import application
        try:
            from . import gtk
            from .gtk_core_v4 import GtkResponseController, V4StdioCoreSession
        except ImportError:
            import gtk
            from gtk_core_v4 import GtkResponseController, V4StdioCoreSession
        return gtk.run(args.core_host, sys.stdin.buffer, sys.stdout.buffer, api_version=args.gui_api_version,
            _application_runner=lambda path: application._run_gui(path,
                lambda host: GtkResponseController(V4StdioCoreSession(host))))
    except Exception:
        sys.stderr.write("GUI test driver unavailable; check documented prerequisites.\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
