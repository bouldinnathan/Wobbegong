#!/usr/bin/env python3
"""Run the independent, read-only governance checks used by core CI."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.parallel_checks import Check, run_checks, worker_count, worker_limit


ROOT = Path(__file__).resolve().parents[1]
PYTHON_CHECKS = (
    ("validate_linux_desktop_candidate_contract.py",),
    ("validate_linux_desktop_license_inventory.py", "licensing/linux-desktop/inventory.v1.json"),
    ("validate_phase0_gate_matrix.py", "docs/phase0-gate-matrix.v1.json"),
    ("validate_master_requirement_traceability.py",),
    ("validate_linux_native_storage_workflow.py",),
    ("validate_secure_identity_wire.py",),
    ("validate_device_bound_identity_wire.py",),
    ("validate_device_bound_recovery_wire.py",),
    ("validate_secure_recovery_wire.py",),
    ("validate_secure_endpoint_wire.py",),
    ("validate_secure_bootstrap_wire.py",),
    ("validate_secure_file_wire.py",),
    ("validate_secure_client_contract.py",),
    ("validate_secure_client_response_contract.py",),
    ("validate_secure_client_response_wire.py",),
    ("validate_secure_client_wire.py",),
    ("validate_vodozemac_patch.py",),
    ("validate_libspa_patch.py",),
    ("validate_vendored_patch_records.py",),
)


def checks() -> list[Check]:
    return [Check(arguments[0], [sys.executable, f"scripts/{arguments[0]}", *arguments[1:]])
            for arguments in PYTHON_CHECKS] + [
        Check("linux-native-storage-issue.test.js",
              ["node", ".github/scripts/linux-native-storage-issue.test.js"])]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=worker_count, default=1,
                        help=f"independent worker processes, 1 to {worker_limit()} (default: 1)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        default=os.environ.get("WOBBEGONG_TEST_VERBOSE") == "1",
                        help="show successful checks too (also WOBBEGONG_TEST_VERBOSE=1)")
    options = parser.parse_args(argv)
    return run_checks(checks(), options.jobs, verbose=options.verbose, cwd=ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
