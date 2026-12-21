"""Start a single account-free router inside the Home Assistant app container."""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import time


DATA = Path("/data")
HOME = DATA / "wobbegong"
STATE = HOME / "wobbegong-router"
CONFIG = HOME / "config"
CLI = "/usr/local/bin/wbg"
DAEMON = "/usr/local/bin/wbgd"
USER = 19410
NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
MAILBOX_FLAGS = {"off": None, "checks": "--allow-mailbox-checks", "copies": "--allow-mailbox-copies"}
LIMITS = {
    "media_mib": (1, 4096),
    "local_reserve_mib": (0, 4096),
    "retention_hours": (1, 720),
    "forward_kib_s": (128, 1024),
    "serve_kib_s": (128, 1024),
}
RESTORE = "Router storage is incomplete. Stop the app and restore the complete stopped backup."


def private_ipv4(value):
    return any(ipaddress.IPv4Address(value) in net for net in NETWORKS)


def options():
    fd = os.open(DATA / "options.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError
        raw = source.read(8193)
    if len(raw) > 8192:
        raise ValueError
    settings = json.loads(raw)
    allowed = {"private_network", "upstream", "mailbox_background"}
    if not isinstance(settings, dict) or set(settings) - LIMITS.keys() - allowed:
        raise ValueError
    if type(settings.get("private_network")) is not bool:
        raise ValueError
    mode = settings.setdefault("mailbox_background", "off")
    if not isinstance(mode, str) or mode not in MAILBOX_FLAGS:
        raise SystemExit("Choose off, checks or copies for Background mail.")
    if mode != "off" and not settings["private_network"]:
        raise SystemExit("Set Background mail to off while Private network is disabled.")
    for field, (low, high) in LIMITS.items():
        number = settings.get(field)
        if type(number) is not int or not low <= number <= high:
            raise SystemExit(f"Set {field} to a whole number between {low} and {high}.")
    if settings["local_reserve_mib"] > settings["media_mib"]:
        raise SystemExit("The local reserve cannot exceed the media quota.")
    upstream = settings.get("upstream", "")
    if not isinstance(upstream, str):
        raise ValueError
    if upstream:
        match = re.fullmatch(r"([0-9.]+):([1-9][0-9]{0,4})#(?:WBG0:)?(?:[0-9a-fA-F]{64}|[A-Za-z0-9_-]{43})", upstream)
        if not match or int(match[2]) > 65535 or not private_ipv4(match[1]):
            raise SystemExit("Use a verified private IPv4:PORT#PUBLIC_KEY upstream or leave it blank.")
    return settings


def container_address():
    # The default Supervisor bridge exposes eth0. Do not resolve hostnames,
    # enumerate other networks or fall back to a wildcard bind.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        result = fcntl.ioctl(sock, 0x8915, b"eth0".ljust(40, b"\0"))  # Linux SIOCGIFADDR
    address = socket.inet_ntoa(result[20:24])
    if not private_ipv4(address):
        raise SystemExit("The app needs a private IPv4 bridge. Leave host networking disabled.")
    return address


def enter_profile(networked):
    # Only the first private directory needs root. Never recursively change
    # ownership, reset an old profile, or give a daemon Supervisor credentials.
    fresh = False
    try:
        info = HOME.lstat()
    except FileNotFoundError:
        if networked:
            raise SystemExit(RESTORE)
        HOME.mkdir(mode=0o700)
        os.chown(HOME, USER, USER, follow_symlinks=False)
        info = HOME.lstat()
        fresh = True
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != USER or info.st_mode & 0o077:
        raise SystemExit(RESTORE)
    os.setgroups([])
    os.setgid(USER)
    os.setuid(USER)
    os.environ.clear()
    os.environ.update(HOME=str(HOME), XDG_STATE_HOME=str(HOME), XDG_CONFIG_HOME=str(CONFIG),
                      TOKIO_WORKER_THREADS="2", PATH="/usr/bin:/bin")
    os.chdir(HOME)
    if fresh:
        STATE.mkdir(mode=0o700)
        CONFIG.mkdir(mode=0o700)
        return True
    # Keep both sets of witnesses. The managed daemon checks their contents
    # under its lease and rejects a different key, block store or mailbox.
    try:
        for directory in (STATE, CONFIG, CONFIG / "wobbegong", STATE / "blocks",
                          STATE / "mailboxes", STATE / "relay-dht"):
            if not stat.S_ISDIR(directory.lstat().st_mode):
                raise SystemExit(RESTORE)
        witnesses = ("router-identity.pub", "router-blockstore.id", "router-mailbox.id")
        required = [base / name for base in (STATE, CONFIG / "wobbegong") for name in witnesses]
        required += [STATE / name for name in ("hop.key", "profile-role", "router-limits.json",
                                               "blocks/blocks.db", "mailboxes/router-mailbox.id",
                                               "relay-dht/dht.sqlite")]
        for path in required:
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != USER
                    or info.st_nlink != 1 or not info.st_size):
                raise SystemExit(RESTORE)
    except OSError:
        raise SystemExit(RESTORE) from None
    return False


def serve(command):
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)

    def stop(signum, frame):
        child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        deadline = time.monotonic() + 30
        while child.poll() is None and time.monotonic() < deadline:
            if (STATE / "daemon-ipc.json").is_file():
                result = subprocess.run([CLI, "--data-dir", STATE, "router", "fingerprint"],
                                        capture_output=True, timeout=5)
                fields = result.stdout.split()
                if (result.returncode == 0 and len(fields) == 2
                        and re.fullmatch(rb"SHA256:[A-Za-z0-9+/]{43}", fields[1])):
                    print("Router ready. Public fingerprint", fields[1].decode("ascii"), flush=True)
                    return child.wait()
            time.sleep(0.15)
        raise SystemExit("Router did not start. Check the app settings and restore any missing router data.")
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=30)


def main():
    os.umask(0o077)
    settings = options()
    networked = settings["private_network"]
    address = container_address() if networked else "127.0.0.1"
    upstream = settings.get("upstream") if networked else None
    fresh = enter_profile(networked)
    # A restored CLI preference could enable background access even when the
    # app sends no flags. Preserve the file for the operator to resolve.
    try:
        (STATE / "router-mailbox-mode").lstat()
    except FileNotFoundError:
        pass
    else:
        raise SystemExit("Separate mailbox setting found. Stop the app and follow the "
                         "Background mail recovery steps in Documentation.")
    router = [DAEMON, "--managed-router", "--relay", "--allow-pinned-remote-relays",
              "--no-relay-discovery", "--bootstrap-relay", upstream or "none",
              "--data-dir", STATE, "--listen-addr", f"{address}:19410"]
    if flag := MAILBOX_FLAGS[settings["mailbox_background"]]:
        router.append(flag)
    limits = [CLI, "--data-dir", STATE, "router", "limits"]
    if fresh:
        # The CLI only edits a router after it has established its role.
        # Seed owner-only limits in the *new* empty directory, then ask the
        # installed tools to validate them before creating the identity.
        with (STATE / "router-limits.json").open("x") as initial:
            json.dump({key: settings[key] for key in LIMITS}, initial)
    else:
        for field in LIMITS:
            limits.extend(["--" + field.replace("_", "-"), str(settings[field])])
    for args in (router + ["--check-router-config"], limits):
        if subprocess.run(args, capture_output=True, timeout=10).returncode:
            raise SystemExit("Cannot apply router options. Check the installed tools, upstream and saved limits.")
    print("Private bridge enabled." if networked else "Local setup only. Private network access is off.", flush=True)
    return serve(router)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, RecursionError):
        sys.exit("Invalid router configuration. Review the app options.")
    except (OSError, subprocess.SubprocessError):
        sys.exit("Cannot start the router. Check app storage, network and the installed Linux binaries.")
