#!/usr/bin/env python3
"""Run unittest or Cargo tests with compact output; use --verbose for details.

Arguments after python/rust go to the original runner unchanged. Explicit Python
test files use automatic isolated workers; --jobs N overrides their count.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.parallel_checks import (Check, automatic_workers, run_checks,
                                     worker_count, worker_limit)


def _verbose(arguments: list[str]) -> bool:
    return any(argument == "--verbose" or
               (argument.startswith("-v") and set(argument[1:]) == {"v"})
               for argument in arguments)


def command_for(runner: str, arguments: list[str], verbose: bool) -> list[str]:
    if runner == "python":
        options = ["-v"] if verbose else ([] if _verbose(arguments) else ["-q", "-b"])
        # Discovery must remain first; output options must precede a user's --.
        discovery = 1 if arguments and arguments[0].lower() == "discover" else 0
        return [sys.executable, "-m", "unittest", *arguments[:discovery],
                *options, *arguments[discovery:]]

    separator = arguments.index("--") if "--" in arguments else len(arguments)
    cargo = arguments[:separator]
    harness = arguments[separator + 1:]
    # Cargo forwards --quiet to libtest itself. Adding it after -- as well would
    # fail with a duplicate-option error. Preserve explicit output requests.
    explicit_format = any(argument in ("--list", "--format", "-q", "--quiet")
                          or argument.startswith("--format=") for argument in harness)
    explicit_cargo = _verbose(cargo) or any(argument in ("-q", "--quiet") for argument in cargo)
    options = [] if verbose or explicit_cargo or explicit_format else ["--quiet"]
    return ["cargo", "test", *options, *arguments]


def count_test_files(paths: list[str]) -> tuple[int, int]:
    """Load each file in its own process, keeping mocks/imports out of this one."""
    helper = Path(__file__).with_name("count_python_tests.py").resolve()
    with tempfile.TemporaryDirectory(prefix="wobbegong-test-count-") as directory:
        outputs = [Path(directory) / f"{index}.json" for index in range(len(paths))]
        checks = [Check(f"count {path}", [sys.executable, str(helper), str(output), path])
                  for path, output in zip(paths, outputs)]
        status = run_checks(checks, min(16, worker_limit(), len(checks)), summary=False)
        if status:
            return status, 0
        total = 0
        try:
            for output in outputs:
                with output.open("rb") as source:
                    data = source.read(129)
                if len(data) > 128:
                    raise ValueError("oversized count")
                count = json.loads(data)["tests"]
                if type(count) is not int or count < 0:
                    raise ValueError("invalid count")
                total += count
        except (OSError, ValueError, KeyError, TypeError):
            print("test runner: unable to read collected test counts", file=sys.stderr)
            return 1, 0
    return 0, total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        usage="%(prog)s [-h] [-v] [--jobs N] {python,rust} [runner arguments ...]")
    parser.add_argument("-v", "--verbose", action="store_true",
                        default=os.environ.get("WOBBEGONG_TEST_VERBOSE") == "1",
                        help="show individual tests (also WOBBEGONG_TEST_VERBOSE=1)")
    parser.add_argument("--jobs", type=worker_count,
                        help=f"isolated Python file workers, 1 to {worker_limit()}; "
                        "default: automatic, proportional to test count")
    parser.add_argument("runner", choices=("python", "rust"))
    arguments = list(sys.argv[1:] if argv is None else argv)
    # Parse only our prefix: argparse.REMAINDER can consume a leading -- that
    # belongs to Cargo's harness, changing an exact selector into a Cargo option.
    boundary = next((index for index, value in enumerate(arguments)
                     if value in ("python", "rust")), len(arguments))
    options = parser.parse_args(arguments[:boundary + 1])
    runner_arguments = arguments[boundary + 1:]
    files_only = bool(runner_arguments) and all(
        not argument.startswith("-") and argument.endswith(".py") for argument in runner_arguments)
    jobs = options.jobs
    if jobs is None and options.runner == "python" and files_only:
        status, total = count_test_files(runner_arguments)
        if status:
            return status
        jobs = automatic_workers(total)
        print(f"test runner: {total} tests; automatic workers={jobs} "
              f"(CPU limit={worker_limit()})", file=sys.stderr, flush=True)
    if jobs is not None and jobs > 1:
        if options.runner != "python":
            parser.error("--jobs is for Python files; pass Rust concurrency options after rust")
        if not files_only:
            parser.error("--jobs > 1 requires explicit .py test files only; "
                         "use --jobs 1 for discovery, selectors or unittest options")
        return run_checks([Check(path, command_for("python", [path], options.verbose))
                           for path in runner_arguments], jobs,
                          verbose=options.verbose, show_success=True)
    command = command_for(options.runner, runner_arguments, options.verbose)
    try:
        # Replace this process so signals, streams and test exit status are kept.
        os.execvp(command[0], command)
    except OSError as error:
        print("test runner: unable to start the selected runner", file=sys.stderr)
        return 127 if isinstance(error, FileNotFoundError) else 126
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
