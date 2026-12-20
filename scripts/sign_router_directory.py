#!/usr/bin/env python3
"""Create a private Ed25519 publisher key or sign a Wobbegong router list or withdrawal offline."""

import argparse
import base64
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import termios
import time

try:
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization as encoding
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    raise SystemExit("Install the Python cryptography package on the offline signing host.") from None


PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
DIRECTORY = os.O_DIRECTORY | os.O_NOFOLLOW
DOMAIN = b"wbg.v1.router-directory\0"


def passphrase(prompt=b"Passphrase: "):
    # Never fall back to a pipe, stdin or an echoing prompt.
    fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    try:
        original = termios.tcgetattr(fd)
        hidden = original.copy()
        hidden[3] = (hidden[3] | termios.ICANON) & ~(termios.ECHO | termios.ECHONL)
        try:
            termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
            os.write(fd, prompt)
            line = os.read(fd, 1025)
        finally:
            termios.tcsetattr(fd, termios.TCSAFLUSH, original)
            os.write(fd, b"\n")
    finally:
        os.close(fd)
    if not line.endswith(b"\n") or not 2 <= len(line) <= 1024:
        raise SystemExit("Enter a nonempty passphrase of at most 1023 bytes.")
    return line[:-1]


@contextmanager
def parent(path):
    """Resolve each directory without following links and keep the parent pinned."""
    if not path.name or path.name == "..":
        raise ValueError
    fd = os.open(".", DIRECTORY | os.O_PATH)
    try:
        for part in path.parent.parts:
            child = os.open(part, DIRECTORY | os.O_PATH, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_file(path, *, key=False):
    with parent(path) as directory:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY,
                     dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or not 0 < info.st_size <= 4096 or info.st_mode & 0o022
                or (key and stat.S_IMODE(info.st_mode) != 0o600)):
            raise SystemExit("Use an owned regular file up to 4096 bytes with mode 0600.")
        data = stream.read(4097)
        if len(data) != info.st_size:
            raise ValueError
        return data


def write_new(directory, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                 dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(fd)


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def routers(data):
    entries = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(entries, list) or not 1 <= len(entries) <= 8:
        raise ValueError
    operators, addresses, keys = set(), set(), set()
    ordered = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.keys() != {"operator", "pin"}:
            raise ValueError
        operator, pin = entry["operator"], entry["pin"]
        if not isinstance(operator, str) or not re.fullmatch(r"[a-z0-9-]{1,32}", operator):
            raise ValueError
        if not isinstance(pin, str) or len(pin) > 65:
            raise ValueError
        address, key = pin.split("#")
        host, port = address.split(":")
        ip = ipaddress.IPv4Address(host)
        if (not any(ip in network for network in PRIVATE) or not 1 <= int(port) <= 65535
                or address != f"{ip}:{int(port)}" or not re.fullmatch(r"[A-Za-z0-9_-]{43}", key)):
            raise ValueError
        raw = base64.urlsafe_b64decode(key + "=")
        if (b64(raw) != key or not any(raw) or raw[-1] & 0x80
                or operator in operators or address in addresses or key in keys):
            raise ValueError
        operators.add(operator)
        addresses.add(address)
        keys.add(key)
        # Match the field order of Router in crates/wbg-daemon/src/router_directory.rs.
        ordered.append({"operator": operator, "pin": pin})
    return ordered


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def sign(args, directory):
    try:
        entries = [] if args.command == "withdraw" else routers(read_file(args.routers_json))
    except (ValueError, RecursionError):
        raise SystemExit("Invalid private router list. Check the JSON, operator IDs and pins.") from None
    pem = read_file(args.private_key, key=True)
    if not pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") or pem.count(b"-----BEGIN") != 1:
        raise SystemExit("Use an encrypted Ed25519 PKCS#8 PEM key.")
    key = encoding.load_pem_private_key(pem, password=passphrase())
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("Use an encrypted Ed25519 PKCS#8 PEM key.")
    public = key.public_key().public_bytes(encoding.Encoding.Raw, encoding.PublicFormat.Raw)
    issued = int(time.time())
    body = {"issued_at": issued, "expires_at": issued + args.hours * 3600, "routers": entries}
    if args.command == "withdraw":
        body["withdraw_all"] = True
    document = compact({"directory": body, "signature": b64(key.sign(DOMAIN + compact(body)))})
    os.mkdir(args.new_dir.name, 0o700, dir_fd=directory)
    output = os.open(args.new_dir.name, DIRECTORY | os.O_RDONLY, dir_fd=directory)
    try:
        if os.fstat(output).st_uid != os.getuid():
            raise ValueError
        os.fchmod(output, 0o700)
        write_new(output, "router-directory.pub", b64(public).encode("ascii") + b"\n")
        write_new(output, "router-directory.json", document + b"\n")
        os.fsync(output)
    finally:
        os.close(output)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # A mistaken argument can contain a private path or router invitation.
        self.print_usage()
        self.exit(2, "Invalid arguments. Enter passphrases only at the hidden prompt.\n")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Create a new encrypted signing key.")
    init.add_argument("private_key", type=Path)
    publish = commands.add_parser("sign", help="Create a new signed directory.", allow_abbrev=False)
    publish.add_argument("private_key", type=Path)
    publish.add_argument("routers_json", type=Path)
    withdraw = commands.add_parser("withdraw", help="Withdraw all private router recommendations.",
                                   allow_abbrev=False)
    withdraw.add_argument("private_key", type=Path)
    for command in (publish, withdraw):
        command.add_argument("new_dir", type=Path)
        command.add_argument("--hours", type=int, choices=range(1, 25), default=1, metavar="1..24")
    args = parser.parse_args()
    os.umask(0o077)
    target = args.private_key if args.command == "init" else args.new_dir
    try:
        with parent(target) as directory:
            try:
                os.stat(target.name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise SystemExit("Choose a new output path. Existing files and directories are protected.")
            if args.command == "init":
                password = passphrase()
                if password != passphrase(b"Repeat passphrase: "):
                    raise SystemExit("Passphrases did not match.")
                pem = Ed25519PrivateKey.generate().private_bytes(
                    encoding.Encoding.PEM, encoding.PrivateFormat.PKCS8,
                    encoding.BestAvailableEncryption(password))
                write_new(directory, target.name, pem)
                print("Encrypted publisher key created. Keep it offline.")
            else:
                sign(args, directory)
                if args.command == "withdraw":
                    print("Signed withdrawal created. Distribute it to every affected profile. "
                          "Manually pinned routers remain approved.")
                else:
                    print("Signed private list created. Verify the publisher key separately.")
    except (OSError, termios.error, ValueError, TypeError, UnsupportedAlgorithm, KeyboardInterrupt):
        raise SystemExit("Operation failed. Check the terminal, file permissions, key and passphrase.") from None


if __name__ == "__main__":
    main()
