"""Identity-retaining Linux process-group observation and cleanup.

Capture must be the first operation after ``Popen`` in the single child-reaper
thread.  The direct session leader then stays waitable with
``waitid(WNOWAIT)`` until the last numeric process-group observation or signal.
Keeping that zombie leader unreaped reserves both its PID and process-group ID;
callers must not use a second child reaper while an :class:`OwnedProcessGroup`
is active.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


MAX_PROC_STAT_BYTES = 4096
MAX_PROC_ENTRIES = 65536
MAX_GROUP_MEMBERS = 4096
MAX_GRACE_SECONDS = 30.0


class OwnedProcessError(RuntimeError):
    """The owned process boundary could not be proved or cleaned safely."""


class OwnershipLost(OwnedProcessError):
    """The retained leader identity is absent, changed, or already reaped."""


class ProcessDisappeared(OwnershipLost):
    """A proc entry vanished during a bounded inventory race."""


class CleanupIncomplete(OwnedProcessError):
    """An owned leader or live group member survived bounded cleanup."""


@dataclass(frozen=True)
class ProcessStat:
    """Bounded fields from one Linux ``/proc/PID/stat`` record."""

    pid: int
    state: str
    process_group: int
    session: int
    start_ticks: int


@dataclass(frozen=True)
class ProcessIdentity:
    """The immutable fields that bind one spawned session leader."""

    pid: int
    process_group: int
    session: int
    start_ticks: int


@dataclass(frozen=True)
class StopResult:
    """Bounded cleanup outcome for one reaped leader."""

    returncode: int
    term_sent: bool
    kill_sent: bool


def _require_linux_wait_boundary() -> None:
    if (
        sys.platform != "linux"
        or not Path("/proc").is_dir()
        or not hasattr(os, "waitid")
        or not hasattr(os, "WNOWAIT")
    ):
        raise OwnedProcessError("owned process observation unavailable")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise OwnedProcessError("owned process child policy refused")


def require_owned_process_support() -> None:
    """Refuse before spawning when Linux cannot retain direct-child identity."""
    _require_linux_wait_boundary()


def _read_process_stat(pid: int) -> ProcessStat:
    if type(pid) is not int or pid <= 1:
        raise OwnershipLost("owned process identity refused")
    try:
        with Path(f"/proc/{pid}/stat").open("rb") as stream:
            data = stream.read(MAX_PROC_STAT_BYTES + 1)
    except (FileNotFoundError, ProcessLookupError):
        raise ProcessDisappeared("owned process identity lost") from None
    except OSError as error:
        raise OwnershipLost("owned process identity unavailable") from error
    if len(data) > MAX_PROC_STAT_BYTES or not data.startswith(f"{pid} (".encode()):
        raise OwnershipLost("owned process identity malformed")
    try:
        fields = data.rstrip(b"\n").rsplit(b") ", 1)[1].split()
        state = fields[0].decode("ascii")
        process_group = int(fields[2])
        session_id = int(fields[3])
        start_ticks = int(fields[19])
    except (IndexError, UnicodeDecodeError, ValueError):
        raise OwnershipLost("owned process identity malformed") from None
    if len(state) != 1 or start_ticks <= 0:
        raise OwnershipLost("owned process identity malformed")
    return ProcessStat(pid, state, process_group, session_id, start_ticks)


def _group_members(identity: ProcessIdentity) -> tuple[ProcessStat, ...]:
    members: list[ProcessStat] = []
    inspected = 0
    try:
        entries = os.scandir("/proc")
    except OSError as error:
        raise OwnershipLost("owned process inventory unavailable") from error
    with entries:
        for entry in entries:
            if not entry.name.isdecimal():
                continue
            candidate_pid = int(entry.name)
            if candidate_pid <= 1:
                continue
            inspected += 1
            if inspected > MAX_PROC_ENTRIES:
                raise OwnershipLost("owned process inventory bound exceeded")
            try:
                stat = _read_process_stat(candidate_pid)
            except ProcessDisappeared:
                continue
            if stat.process_group != identity.process_group:
                continue
            if stat.session != identity.session:
                raise OwnershipLost("owned process group crossed sessions")
            members.append(stat)
            if len(members) > MAX_GROUP_MEMBERS:
                raise OwnershipLost("owned process group bound exceeded")
    members.sort(key=lambda item: (item.pid, item.start_ticks))
    return tuple(members)


class OwnedProcessGroup:
    """One direct child/session whose leader remains unreaped during group use."""

    def __init__(self, process: subprocess.Popen, identity: ProcessIdentity):
        self.process = process
        self.identity = identity
        self._sealed = False
        self._terminal_seen = False

    @classmethod
    def capture(cls, process: subprocess.Popen) -> "OwnedProcessGroup":
        """Bind an unreaped direct child that is also its session/group leader."""
        _require_linux_wait_boundary()
        if process.returncode is not None or type(process.pid) is not int:
            raise OwnershipLost("owned process was already reaped")
        stat = _read_process_stat(process.pid)
        if stat.process_group != process.pid or stat.session != process.pid:
            raise OwnershipLost("owned process is not its session leader")
        identity = ProcessIdentity(
            pid=process.pid,
            process_group=stat.process_group,
            session=stat.session,
            start_ticks=stat.start_ticks,
        )
        group = cls(process, identity)
        group._wait_reserved()
        return group

    def _invalidate(self, message: str, cause: BaseException | None = None):
        self._sealed = True
        if cause is None:
            raise OwnershipLost(message) from None
        raise OwnershipLost(message) from cause

    def _require_open(self) -> ProcessStat:
        if self._sealed or self.process.returncode is not None:
            self._sealed = True
            raise OwnershipLost("owned process operations are sealed")
        try:
            stat = _read_process_stat(self.identity.pid)
        except OwnedProcessError as error:
            self._invalidate("owned process identity lost", error)
        if (
            stat.pid != self.identity.pid
            or stat.process_group != self.identity.process_group
            or stat.session != self.identity.session
            or stat.start_ticks != self.identity.start_ticks
        ):
            self._invalidate("owned process identity changed")
        return stat

    def _wait_reserved(self) -> bool:
        """Prove this exact PID remains our waitable direct child."""
        self._require_open()
        try:
            result = os.waitid(
                os.P_PID,
                self.identity.pid,
                os.WEXITED | os.WNOHANG | os.WNOWAIT,
            )
        except ChildProcessError as error:
            self._invalidate("owned process was reaped elsewhere", error)
        except OSError as error:
            self._invalidate("owned process wait unavailable", error)
        if result is not None and result.si_pid != self.identity.pid:
            self._invalidate("owned process wait identity changed")
        self._require_open()
        if result is not None:
            self._terminal_seen = True
        return result is not None

    def terminal(self) -> bool:
        """Observe exit without reaping, preserving the PID/PGID reservation."""
        return self._wait_reserved()

    def wait_terminal(self, timeout: float, *, poll_interval: float = 0.01) -> bool:
        """Boundedly wait for an exit observation without consuming it."""
        _require_duration(timeout, allow_zero=True)
        _require_poll_interval(poll_interval)
        deadline = time.monotonic() + timeout
        while True:
            if self.terminal():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(poll_interval, remaining))

    def members(self) -> tuple[ProcessStat, ...]:
        """Return a bounded group snapshot while revalidating the leader twice."""
        self._wait_reserved()
        try:
            members = _group_members(self.identity)
        except OwnedProcessError as error:
            self._invalidate("owned process inventory lost", error)
        leader = self._require_open()
        if not any(
            item.pid == leader.pid and item.start_ticks == leader.start_ticks
            for item in members
        ):
            self._invalidate("owned process leader missing from group")
        return members

    def live_descendants(self) -> tuple[ProcessStat, ...]:
        """Return non-zombie group members other than the retained leader."""
        return tuple(
            item
            for item in self.members()
            if item.pid != self.identity.pid and item.state != "Z"
        )

    def signal(self, signum: int) -> None:
        """Signal only the still-bound group while its leader PID is reserved."""
        if signum not in (signal.SIGTERM, signal.SIGKILL):
            raise ValueError("owned process signal refused")
        self._wait_reserved()
        try:
            os.killpg(self.identity.process_group, signum)
        except ProcessLookupError:
            # The retained leader normally keeps the group present. Treat a
            # disappearing group as identity loss, not as successful cleanup.
            self._invalidate("owned process group disappeared")
        except OSError as error:
            self._invalidate("owned process group signal refused", error)

    def quiet(self) -> bool:
        """Return true only when the leader is terminal and no member can run."""
        return self.terminal() and not self.live_descendants()

    def reap_terminal(self) -> int:
        """Seal every group operation, then consume an already observed exit."""
        if not self._terminal_seen:
            raise OwnedProcessError("owned process exit was not observed")
        if not self._wait_reserved():
            self._invalidate("owned process terminal state changed")
        self._sealed = True
        try:
            return self.process.wait(timeout=1)
        except (ChildProcessError, OSError, subprocess.TimeoutExpired) as error:
            raise OwnershipLost("owned process terminal reap failed") from error


def _require_duration(value: float, *, allow_zero: bool = False) -> None:
    if (
        type(value) not in (int, float)
        or not math.isfinite(value)
        or value < 0
        or (not allow_zero and value == 0)
        or value > MAX_GRACE_SECONDS
    ):
        raise ValueError("owned process duration refused")


def _require_poll_interval(value: float) -> None:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 0.1:
        raise ValueError("owned process poll interval refused")


def stop_owned_process_groups(
    groups: list[OwnedProcessGroup],
    *,
    term_grace: float = 2.0,
    kill_grace: float = 2.0,
    poll_interval: float = 0.01,
) -> tuple[StopResult, ...]:
    """Terminate, drain and reap exact groups without any post-reap group use."""
    _require_duration(term_grace, allow_zero=True)
    _require_duration(kill_grace, allow_zero=True)
    _require_poll_interval(poll_interval)
    if len({id(group) for group in groups}) != len(groups):
        raise ValueError("duplicate owned process group")

    pending = list(groups)
    term_sent: dict[int, bool] = {id(group): False for group in groups}
    kill_sent: dict[int, bool] = {id(group): False for group in groups}
    results: dict[int, StopResult] = {}
    failures: list[OwnedProcessError] = []

    def finish_quiet() -> None:
        for group in tuple(pending):
            try:
                if not group.quiet():
                    continue
                code = group.reap_terminal()
            except OwnedProcessError as error:
                failures.append(error)
                pending.remove(group)
                continue
            results[id(group)] = StopResult(
                code,
                term_sent[id(group)],
                kill_sent[id(group)],
            )
            pending.remove(group)

    finish_quiet()
    for group in tuple(pending):
        try:
            group.signal(signal.SIGTERM)
            term_sent[id(group)] = True
        except OwnedProcessError as error:
            failures.append(error)
            pending.remove(group)

    _drain_until(pending, term_grace, poll_interval, finish_quiet)
    for group in tuple(pending):
        try:
            group.signal(signal.SIGKILL)
            kill_sent[id(group)] = True
        except OwnedProcessError as error:
            failures.append(error)
            pending.remove(group)

    _drain_until(pending, kill_grace, poll_interval, finish_quiet)
    if pending:
        failures.append(CleanupIncomplete("owned process cleanup incomplete"))
    if failures:
        raise failures[0]
    return tuple(results[id(group)] for group in groups)


def _drain_until(
    pending: list[OwnedProcessGroup],
    duration: float,
    poll_interval: float,
    finish_quiet,
) -> None:
    deadline = time.monotonic() + duration
    while pending:
        finish_quiet()
        if not pending:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(poll_interval, remaining))
