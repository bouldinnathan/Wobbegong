#!/usr/bin/env python3
"""Explicit source-tree test launcher; never imported or shipped by clients."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from protocol import GuiApiError, serve
from capabilities import BACKENDS, WEB_VIEWPORTS, describe_backend


def main(argv=None):
    parser = argparse.ArgumentParser(description="GuiTestApiV1 / opt-in native V2: disposable synthetic GUI only; no production mode")
    parser.add_argument("--allow-synthetic-ui", action="store_true", required=True)
    parser.add_argument("--backend", choices=BACKENDS, required=True)
    parser.add_argument("--gui-api-version", type=int, choices=(1, 2), default=1,
                        help="V2 adds native synthetic attachment observations; web remains V1")
    parser.add_argument("--describe", action="store_true",
                        help="Print fixed API support as JSON; do not start a GUI or probe readiness")
    parser.add_argument("--headed", action="store_true", help="Web fixture: show the disposable browser")
    parser.add_argument("--viewport", choices=WEB_VIEWPORTS,
                        help="Web fixture only: fixed desktop (default) or mobile viewport")
    parser.add_argument("--core-host", type=Path)
    parser.add_argument("--qt-driver", type=Path)
    args = parser.parse_args(argv)
    if args.gui_api_version == 2 and args.backend == "web":
        parser.error("GUI API version 2 supports only GTK and Qt fixtures")
    if args.describe:
        if args.headed or args.viewport is not None or args.core_host is not None or args.qt_driver is not None:
            parser.error("--describe does not accept GUI startup options")
        print(json.dumps(describe_backend(args.backend, api_version=args.gui_api_version), separators=(",", ":")))
        return 0
    if args.backend != "web" and args.core_host is None:
        parser.error("native fixtures require an explicit synthetic --core-host")
    if args.backend == "web" and (args.core_host or args.qt_driver):
        parser.error("the web fixture does not accept native executable paths")
    if args.backend != "web" and args.headed:
        parser.error("--headed applies only to the web fixture")
    if args.backend != "web" and args.viewport is not None:
        parser.error("--viewport applies only to the web fixture")
    if args.backend == "qt" and args.qt_driver is None:
        parser.error("Qt requires its separately built --qt-driver")
    if args.backend != "qt" and args.qt_driver:
        parser.error("--qt-driver applies only to Qt")
    try:
        if args.backend == "gtk":
            from gtk import run
            return run(str(args.core_host), sys.stdin.buffer, sys.stdout.buffer, api_version=args.gui_api_version)
        if args.backend == "qt":
            from qt import QtAdapter
            adapter = QtAdapter(args.qt_driver, args.core_host, api_version=args.gui_api_version)
        else:
            from web import WebAdapter
            adapter = WebAdapter(headed=args.headed, viewport=args.viewport or "desktop")
        return serve(adapter, sys.stdin.buffer, sys.stdout.buffer, api_version=args.gui_api_version)
    except Exception:
        # No backend exception strings, paths, environment or browser logs.
        sys.stderr.write("GUI test driver unavailable; check documented prerequisites.\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
