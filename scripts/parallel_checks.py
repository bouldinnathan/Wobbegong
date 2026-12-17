"""Bounded subprocess scheduling for independent routine checks (no shell)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import TextIO

from scripts.owned_process_group import (
    OwnedProcessGroup,
    require_owned_process_support,
    stop_owned_process_groups,
)


def worker_limit() -> int:
    """At most 80% of the logical CPUs available to this process."""
    try:
        available = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        available = 0
    return max(1, 4 * max(1, available or os.cpu_count() or 1) // 5)


def automatic_workers(test_count: int) -> int:
    """Linear scaling: 978 cases -> 16 workers, 1956 -> 32, CPU capped."""
    if test_count < 0:
        raise ValueError("test count must be nonnegative")
    return min(worker_limit(), max(1, test_count * 16 // 978))


def worker_count(value: str) -> int:
    limit = worker_limit()
    message = f"jobs must be an integer from 1 to {limit} (80% of available CPUs)"
    try:
        count = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(message) from None
    if not 1 <= count <= limit:
        raise argparse.ArgumentTypeError(message)
    return count


@dataclass(frozen=True)
class Check:
    label: str
    command: list[str]


@dataclass
class Running:
    index: int
    process: subprocess.Popen
    stdout: TextIO
    stderr: TextIO
    started: float
    group: OwnedProcessGroup | None

    def close(self) -> None:
        self.stdout.close()
        self.stderr.close()


class Interrupted(Exception):
    def __init__(self, signum: int):
        self.signum = signum


def _stop(children: list[Running]) -> None:
    retained = [child.group for child in children if child.group is not None]
    if retained:
        stop_owned_process_groups(retained)

    # Non-Linux platforms get leader-only cleanup. Never issue a second
    # numeric-PID signal after wait() may have reaped that leader.
    fallback = [child.process for child in children if child.group is None]
    for process in fallback:
        try:
            process.terminate()
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + 2
    survivors = []
    for process in fallback:
        try:
            process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            survivors.append(process)
    for process in survivors:
        process.kill()
        process.wait()


def _stop_and_close(children: list[Running]) -> None:
    try:
        _stop(children)
    finally:
        for child in children:
            child.close()


def _terminal(child: Running) -> bool:
    if child.group is not None:
        return child.group.terminal()
    return child.process.poll() is not None


def _reap(child: Running) -> int:
    if child.group is not None:
        if child.group.live_descendants():
            result = stop_owned_process_groups([child.group])[0]
            return result.returncode or 125
        return child.group.reap_terminal()
    return child.process.wait()


def _replay(source: TextIO, destination: TextIO) -> None:
    source.seek(0)
    shutil.copyfileobj(source, destination)
    destination.flush()


def run_checks(checks: list[Check], jobs: int, *, verbose: bool = False,
               show_success: bool = False, cwd: Path | None = None,
               summary: bool = True) -> int:
    """Run every check once, spool streams to disk, and group completed output.

    Failures do not hide or cancel other checks. Return the first failing
    selection's status; signals use 128 + signal after stopping active workers.
    """
    if not checks or not 1 <= jobs <= worker_limit():
        raise ValueError("provide checks and a worker count within twice the available CPUs")
    if sys.platform == "linux":
        require_owned_process_support()
    active: list[Running] = []
    results: dict[int, int] = {}
    next_index = 0
    started = time.monotonic()
    interruption = 0

    def interrupt(signum: int, _frame: object) -> None:
        # Do not raise between Popen and registering its handle for cleanup.
        nonlocal interruption
        interruption = signum

    previous = {signum: signal.getsignal(signum)
                for signum in (signal.SIGINT, signal.SIGTERM)}
    for signum in previous:
        signal.signal(signum, interrupt)
    try:
        while active or next_index < len(checks):
            if interruption:
                raise Interrupted(interruption)
            while len(active) < jobs and next_index < len(checks) and not interruption:
                index = next_index
                check = checks[index]
                stdout = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")
                stderr = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")
                try:
                    process = subprocess.Popen(check.command, stdout=stdout, stderr=stderr,
                                               cwd=cwd, start_new_session=os.name == "posix")
                except OSError as error:
                    stdout.close()
                    stderr.close()
                    results[index] = 127 if isinstance(error, FileNotFoundError) else 126
                    print(f"[FAIL {results[index]}] {check.label}: unable to start runner",
                          file=sys.stderr, flush=True)
                except BaseException:
                    stdout.close()
                    stderr.close()
                    raise
                else:
                    try:
                        group = (
                            OwnedProcessGroup.capture(process)
                            if sys.platform == "linux"
                            else None
                        )
                    except BaseException:
                        # Capture failure can mean the numeric PID was reaped
                        # and reused. Never fall back to a Popen PID signal.
                        stdout.close()
                        stderr.close()
                        raise
                    active.append(
                        Running(index, process, stdout, stderr, time.monotonic(), group)
                    )
                next_index += 1
            if interruption:
                raise Interrupted(interruption)
            completed = [child for child in active if _terminal(child)]
            if not completed:
                time.sleep(0.05)
                continue
            for child in completed:
                code = _reap(child)
                results[child.index] = code if code >= 0 else 128 - code
                if code or verbose or show_success:
                    status = f"FAIL {results[child.index]}" if code else "PASS"
                    print(f"[{status}] {checks[child.index].label} "
                          f"({time.monotonic() - child.started:.2f}s)",
                          file=sys.stderr, flush=True)
                    _replay(child.stdout, sys.stdout)
                    _replay(child.stderr, sys.stderr)
                child.close()
                active.remove(child)
    except Interrupted as error:
        print(f"checks: interrupted by signal {error.signum}; stopping workers",
              file=sys.stderr, flush=True)
        return 128 + error.signum
    finally:
        # A second Ctrl-C must not interrupt termination and reaping.
        for signum in previous:
            signal.signal(signum, signal.SIG_IGN)
        try:
            _stop_and_close(active)
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
    passed = sum(code == 0 for code in results.values())
    if summary:
        print(f"checks: {passed}/{len(checks)} passed in {time.monotonic() - started:.2f}s "
              f"(workers={min(jobs, len(checks))})", file=sys.stderr, flush=True)
    return next((results[index] for index in range(len(checks)) if results[index]), 0)
