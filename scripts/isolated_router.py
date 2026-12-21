#!/usr/bin/env python3
"""Run the installed Wobbegong router in a rootless Linux filesystem container."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile


NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
ROOT = Path.home() / ".local/state/wobbegong-isolated"
DIRECTORY = os.O_DIRECTORY | os.O_NOFOLLOW
BWRAP = "/usr/bin/bwrap"
DAEMON = "/usr/bin/wbgd"
CLI = "/usr/bin/wbg"
LIMITS = "router-limits.json"


def arguments(settings):
    if not isinstance(settings, dict) or set(settings) not in (
            {"address", "port"}, {"address", "port", "media_mib", "hours"}):
        raise ValueError
    address = settings["address"]
    ip = ipaddress.IPv4Address(address)
    if str(ip) != address or not (address == "127.0.0.1" or any(ip in net for net in NETWORKS)):
        raise SystemExit("Choose this computer's private IPv4 address or 127.0.0.1 for local use.")
    for field, low, high in (("port", 1024, 65535), ("media_mib", 1, 2**32 - 1), ("hours", 1, 2**32 - 1)):
        if field in settings and (type(settings[field]) is not int or not low <= settings[field] <= high):
            raise SystemExit(f"Choose {field} between {low} and {high}.")
    args = [DAEMON, "--managed-router", "--relay", "--allow-pinned-remote-relays",
            "--no-relay-discovery", "--bootstrap-relay", "none", "--data-dir", "/state",
            "--listen-addr", f"{ip}:{settings['port']}"]
    if "media_mib" in settings:
        args.extend(["--media-quota-mib", str(settings["media_mib"]),
                     "--relay-retention-hours", str(settings["hours"])])
    return args


def private(info, directory=False):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or (not directory and info.st_nlink != 1)):
        raise SystemExit("Check router state ownership and permissions. Use 0700 directories and 0600 files.")


def existing():
    private(ROOT.lstat(), directory=True)
    fd = os.open(ROOT / "settings.json", os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        private(info)
        if info.st_size > 1024:
            raise ValueError
        return json.loads(source.read(1025))


def sandbox_command(program):
    return [
        BWRAP, "--unshare-all", "--unshare-user", "--disable-userns",
        "--new-session", "--die-with-parent", "--clearenv", "--cap-drop", "ALL",
        "--setenv", "TOKIO_WORKER_THREADS", "2",
        "--ro-bind", "/usr/lib", "/usr/lib", "--ro-bind", "/usr/lib64", "/usr/lib64",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--ro-bind", program, program, "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
    ]


def with_saved_limits(state, settings):
    legacy = "media_mib" in settings
    try:
        private(os.stat(LIMITS, dir_fd=state, follow_symlinks=False))
        saved = True
    except FileNotFoundError:
        if not legacy:
            raise SystemExit("Saved router limits are missing. Restore the complete stopped profile.")
        saved = False

    # Ask the matching packaged CLI to validate the file or suggest defaults
    # with the same restricted hardware view. No network or writable profile.
    result = subprocess.run([
        *sandbox_command(CLI), "--ro-bind-fd", str(state), "/state",
        "--", CLI, "--data-dir", "/state", "router", "limits",
    ], pass_fds=(state,), stdin=subprocess.DEVNULL, capture_output=True, env={}, timeout=10)
    if result.returncode == 2 and not saved:
        # Older packages have no router limits command. Keep both original flags.
        return settings
    if result.returncode:
        raise SystemExit("Cannot verify the saved limits. Check the router package and restore valid limits.")
    if not legacy:
        return settings
    if not saved:
        # Seed the original caps before a partial edit can replace them with
        # defaults. Never overwrite a setting already saved by the operator.
        limits = json.loads(result.stdout)
        if not isinstance(limits, dict) or not {"media_mib", "retention_hours"} <= limits.keys():
            raise ValueError
        limits.update(media_mib=settings["media_mib"], retention_hours=settings["hours"])
        fd = os.open(LIMITS, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=state)
        with os.fdopen(fd, "w") as out:
            json.dump(limits, out)
            out.flush()
            os.fsync(fd)
        os.fsync(state)

    # Once migrated, a missing policy must never silently restore an older cap.
    network = {key: settings[key] for key in ("address", "port")}
    with tempfile.TemporaryDirectory(dir=ROOT) as staging:
        candidate = Path(staging) / "settings.json"
        with candidate.open("x") as out:
            json.dump(network, out)
            out.flush()
            os.fsync(out.fileno())
        parent = os.open(ROOT, DIRECTORY)
        try:
            if not os.path.samestat(os.fstat(state), os.stat("router", dir_fd=parent, follow_symlinks=False)):
                raise ValueError
            os.replace(candidate, "settings.json", dst_dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(parent)
    return network


def launch(state, args):
    # A separate PID namespace hides host processes. Signal its actual daemon
    # via a pidfd so it can flush storage and remove IPC before Bubblewrap exits.
    reader, writer = os.pipe()
    command = [
        *sandbox_command(DAEMON), "--share-net", "--as-pid-1", "--info-fd", str(writer),
        "--bind-fd", str(state), "/state", "--chdir", "/state", "--", *args,
    ]
    with os.fdopen(reader, "rb") as source, subprocess.Popen(
        command, pass_fds=(writer, state), stdin=subprocess.DEVNULL, env={}, start_new_session=True
    ) as sandbox:
        os.close(writer)
        info = source.read(4096)
        if not info:
            raise SystemExit(sandbox.wait() or 1)
        try:
            daemon = os.pidfd_open(json.loads(info)["child-pid"])
        except ProcessLookupError:
            return sandbox.wait()

        def stop(_number, _frame):
            try:
                signal.pidfd_send_signal(daemon, signal.SIGTERM)
            except ProcessLookupError:
                pass

        old_term = signal.signal(signal.SIGTERM, stop)
        old_int = signal.signal(signal.SIGINT, stop)
        try:
            return sandbox.wait()
        finally:
            signal.signal(signal.SIGINT, old_int)
            signal.signal(signal.SIGTERM, old_term)
            os.close(daemon)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    init = modes.add_parser("init", help="Create a new isolated profile and run it in the foreground.")
    init.add_argument("address", help="This host's private IPv4 address or 127.0.0.1")
    init.add_argument("--port", type=int, default=19410)
    init.add_argument("--media-mib", type=int, default=64)
    init.add_argument("--hours", type=int, default=24)
    modes.add_parser("start", help="Run an existing profile with the saved settings.")
    options = vars(parser.parse_args())
    first = options.pop("action") == "init"
    os.umask(0o077)
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Use an ordinary Linux account without sudo.")
    if not all(os.access(path, os.X_OK) for path in (BWRAP, DAEMON, CLI)):
        raise SystemExit("Install Bubblewrap and the signed Wobbegong Linux package first.")
    if not ROOT.is_absolute() or ROOT.resolve() != ROOT:
        raise SystemExit("Use an absolute home directory without symbolic links.")
    if first:
        args = arguments(options)
        if ROOT.exists():
            raise SystemExit("Profile already exists. Use start or restore a complete backup.")
        # Check nested namespace support and the installed daemon before
        # reserving the permanent profile name. Never run without isolation.
        with tempfile.TemporaryDirectory() as scratch:
            probe = os.open(scratch, DIRECTORY)
            try:
                if launch(probe, [*args, "--check-router-config"]):
                    raise SystemExit("Container preflight failed. Check Bubblewrap and router options.")
            finally:
                os.close(probe)
        try:
            ROOT.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            raise SystemExit("Profile already exists. Use start or restore a complete backup.") from None
        with (ROOT / "settings.json").open("x") as out:
            json.dump(options, out)
        (ROOT / "router").mkdir(mode=0o700)
    else:
        options = existing()
        arguments(options)
    fd = os.open(ROOT / "router", DIRECTORY)
    try:
        private(os.fstat(fd), directory=True)
        if not first:
            key = os.stat("hop.key", dir_fd=fd, follow_symlinks=False)
            private(key)
            if key.st_size != 32:
                raise ValueError
        elif os.listdir(fd):
            raise ValueError
        return launch(fd, arguments(with_saved_limits(fd, options)))
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        raise SystemExit("Cannot start the isolated router. Check Bubblewrap, settings and identity. "
                         "Restore the complete stopped profile if state is missing or damaged.") from None
