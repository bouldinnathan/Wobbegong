#!/usr/bin/env python3
"""Run isolated linked-inbox or cold-boot checks in disposable Linux/KVM guests.

See the daemon README. No host network interfaces, shared folders, or
external routers. Only fixed stage names and timings go to the console.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time


INIT = """#!/bin/sh
export PATH=/bin
/bin/busybox --install -s /bin
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /tmp
chmod 1777 /tmp
ip link set lo up
ip addr add 10.78.0.$ip_id/24 dev eth0
ip link set eth0 up
mount -t ext4 /dev/vda /lab
set -- /dev/vport*p1
test "$#" = 1
test -c "$1"
chown 1000:1000 /lab "$1"
if test "$1" != /dev/vport0p1; then ln -s "$1" /dev/vport0p1; fi
chmod 700 /lab
umask 077
cd /lab
if test "${boot_permissions:-0}" = 1; then
    export WBG_DEVICE_PERMISSION_BOOT_DIR=/tmp/permissions
    mkdir -m 700 "$WBG_DEVICE_PERMISSION_BOOT_DIR"
    chown 1000:1000 "$WBG_DEVICE_PERMISSION_BOOT_DIR"
fi
su -s /bin/sh -c '/runner --exact device_live::tests::offline_day::independent_offline_day --ignored --nocapture' trial >/dev/null 2>&1
cd /
sync
umount /lab
poweroff -f
"""


def require(condition, stage):
    if not condition:
        raise RuntimeError(stage)


def note(stage):
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"), stage, flush=True)


def initramfs(root, binary):
    """Only the test binary, its runtime libraries and a static BusyBox."""
    tree = root / "initrd"
    for directory in ("bin", "dev", "etc", "lab", "proc", "sys", "tmp"):
        (tree / directory).mkdir(parents=True)
    (tree / "init").write_text(INIT)
    (tree / "init").chmod(0o755)
    (tree / "etc/passwd").write_text("root:x:0:0::/:/bin/sh\ntrial:x:1000:1000::/lab:/bin/sh\n")
    (tree / "etc/group").write_text("root:x:0:\ntrial:x:1000:\n")
    shutil.copy(binary, tree / "runner")
    (tree / "runner").chmod(0o755)
    shutil.copy(shutil.which("busybox"), tree / "bin/busybox")
    (tree / "bin/busybox").chmod(0o755)
    (tree / "bin/sh").symlink_to("busybox")
    for word in subprocess.check_output(["ldd", binary], text=True).split():
        if word.startswith("/"):
            dest = tree / word.lstrip("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(word, dest)
            dest.chmod(0o755)
    for item in tree.rglob("*"):
        if item.is_dir():
            item.chmod(0o755)
    for name in ["passwd", "group"]:
        (tree / "etc" / name).chmod(0o644)
    names = [str(item.relative_to(tree)) for item in tree.rglob("*")]
    with (root / "initramfs").open("xb") as output:
        subprocess.run(["cpio", "-o", "--quiet", "-H", "newc", "--owner=0:0"],
                       input="\n".join(names) + "\n", text=True, cwd=tree, stdout=output, check=True)


class Switch:
    """Keep each Ethernet frame intact on a private Unix datagram socket."""

    def __init__(self):
        self.ports = {}
        self.lock = threading.Lock()

    def connect(self, port, number):
        address = bytes.fromhex("5254007800") + bytes([number])
        with self.lock:
            self.ports[address] = port
        port.settimeout(1)
        threading.Thread(target=self.forward, args=(port, address), daemon=True).start()

    def forward(self, port, address):
        while True:
            try:
                frame = port.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                return
            if len(frame) < 14 or frame[6:12] != address:
                continue
            with self.lock:
                for mac, peer in self.ports.items():
                    if peer is port or (not frame[0] & 1 and frame[:6] != mac):
                        continue
                    try:
                        peer.send(frame, socket.MSG_DONTWAIT)
                    except OSError:
                        # A sleeping or disconnected guest drops the frame.
                        pass


class Guest:
    def __init__(self, stack, switch, root, args, role, resume=False):
        self.role = role
        number = ("router", "original", "contact", "linked").index(role) + 1
        disk = root / (role + ".img")
        if not resume:
            with disk.open("xb") as image:
                image.truncate(256 << 20)
            subprocess.run(["mkfs.ext4", "-q", "-F", disk], check=True)
        else:
            require(disk.is_file(), "missing disk")
        with ExitStack() as child:
            def pair(kind=socket.SOCK_STREAM):
                parent, guest = socket.socketpair(type=kind)
                stack.enter_context(parent)
                child.enter_context(guest)
                return parent, guest.fileno()

            net, net_fd = pair(socket.SOCK_DGRAM)
            self.net = net
            self.control, control_fd = pair()
            monitor, monitor_fd = pair()
            monitor.settimeout(30)
            self.control.settimeout(90)
            self.stream = stack.enter_context(self.control.makefile("rb"))
            self.qmp = stack.enter_context(monitor.makefile("rb"))
            cmd = [
                args.qemu, "-no-user-config", "-nodefaults", "-display", "none",
                "-no-reboot", "-machine", "pc,accel=kvm", "-cpu", "host", "-m", "768M",
                "-smp", "1", "-kernel", args.kernel, "-initrd", root / "initramfs",
                "-append", f"panic=1 quiet ip_id={number} boot_permissions={int(args.boot_permissions)}",
                "-rtc", "base=utc,clock=host",
                "-drive", f"file={disk},format=raw,if=virtio,cache=writeback",
                "-netdev", f"socket,id=net,fd={net_fd}",
                "-device", f"virtio-net-pci,netdev=net,mac=52:54:00:78:00:0{number},romfile=",
                "-chardev", f"socket,id=control,fd={control_fd}",
                "-device", "virtio-serial-pci", "-device", "virtserialport,chardev=control,name=day",
                "-chardev", f"socket,id=monitor,fd={monitor_fd}",
                "-mon", "chardev=monitor,mode=control",
            ]
            if args.firmware:
                cmd.extend(["-L", args.firmware, "-bios", args.bios])
            self.proc = subprocess.Popen(cmd, pass_fds=(net_fd, control_fd, monitor_fd),
                                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            stack.callback(self.close)
        switch.connect(net, number)
        require("QMP" in json.loads(self.qmp.readline()), "QMP startup")
        monitor.sendall(b'{"execute":"qmp_capabilities"}\n')
        require("return" in json.loads(self.qmp.readline()), "QMP setup")
        boot = self.get("boot")
        require(abs(time.time() - boot) < 2, "guest wall clock mismatch")

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)

    def get(self, event):
        try:
            line = self.stream.readline(300000)
            name, data = json.loads(line)
            require(name == event, "unexpected stage")
            return data
        except (OSError, ValueError, RuntimeError) as exc:
            raise RuntimeError(f"{self.role} did not reach {event} ({type(exc).__name__})") from None

    def send(self, event, data=None):
        # The clients reject even a one-second future issue time. Allow
        # independent RTCs to tick past issuance during private handoffs.
        # Do not adjust guest clocks or relax the product freshness check.
        if event in {"invite", "link", "proof", "history", "page", "request", "grant"}:
            time.sleep(4)
        self.control.sendall(json.dumps([event, data]).encode() + b"\n")

    def poweroff(self):
        self.get("done")
        while True:
            event = json.loads(self.qmp.readline())
            if event.get("event") == "SHUTDOWN":
                require(event["data"].get("reason") == "guest-shutdown", "unclean power-off")
                break
        require(self.proc.wait(timeout=20) == 0, "guest exit status")
        self.net.close()
        note(self.role + " powered off")


def cold_boot(stack, root, args):
    # Separate QEMU processes share just the guest's ext4 disk. A new
    # kernel and runtime tmpfs must not inherit the old boot's permissions.
    for resume in (False, True):
        machine = Guest(stack, Switch(), root, args, "original", resume)
        machine.send("start", ["verify-boot" if resume else "setup-boot"])
        machine.get("paused" if resume else "approved")
        machine.poweroff()
    note("cold boot paused the old link and hosted inbox, fresh approval allowed a new copy")


def exercise(stack, root, args):
    switch = Switch()

    def boot(role, resume=False):
        return Guest(stack, switch, root, args, role, resume)

    router = boot("router")
    router.send("start", ["router"])
    spec = router.get("router")
    require(spec.startswith("10.78.0.1:29410#"), "unexpected test router")
    note("private router ready")
    owner = boot("original")
    peer = boot("contact")
    owner.send("start", ["original", spec])
    peer.send("start", ["contact", spec])
    peer.send("invite", owner.get("invite"))
    left, right = owner.get("compare"), peer.get("compare")
    require(left and left == right, "contact safety codes differ")
    owner.send("verify", right)
    peer.send("verify", left)
    accounts = owner.get("accounts")
    note("verified contact and initial delivery")
    linked = boot("linked")
    linked.send("start", ["linked", spec, *accounts])
    for src, dst, event in [(linked, owner, "link"), (owner, linked, "proof"),
                            (linked, owner, "history"), (owner, linked, "page")]:
        dst.send(event, src.get(event))
    issued, request = linked.get("request")
    require(abs(time.time() - issued) < 2, "request time")
    owner.send("request", request)
    peer.send("grant", owner.get("grant"))
    accepted = peer.get("accepted")
    require(issued <= accepted < issued + 900, "acceptance outside setup window")
    note("selected history imported and longer inbox approved")
    owner.poweroff()
    linked.poweroff()
    peer.send("queue")
    peer.get("queued")
    start = time.monotonic()
    start_wall = time.time()
    require(accepted - 3 <= start_wall < issued + 600, "insufficient setup margin")
    delay = 86400 if args.full_day else 15
    note(f"both owner devices offline, message queued, waiting {delay} seconds")
    while (remaining := delay - (time.monotonic() - start)) > 0:
        require(router.proc.poll() is None and peer.proc.poll() is None, "live guest stopped")
        time.sleep(min(remaining, 30))
    elapsed = time.monotonic() - start
    require(abs(time.time() - start_wall - elapsed) < 30, "wall clock changed")
    require(time.time() < issued + 87300, "inbox expired before boot")
    require(owner.proc.returncode == 0 and linked.proc.returncode == 0, "shutdown not verified")
    note(f"offline interval verified ({int(elapsed)} seconds)")
    second = boot("linked", resume=True)
    second.send("start", ["exchange", spec, *accounts])
    require(second.get("ready") == issued + 87300, "wrong signed lifetime")
    peer.send("later")
    sent = peer.get("sent")
    require(accepted + delay <= sent < issued + 87300, "contact send time")
    second.send("check")
    replied = second.get("replied")
    require(sent - 2 <= replied < issued + 87300, "reply time")
    second.poweroff()
    note("linked inbox caught up and reply confirmed with original off")
    original = boot("original", resume=True)
    original.send("start", ["reopen", spec, *accounts])
    peer.send("catchup")
    peer.poweroff()
    original.poweroff()
    router.send("stop")
    router.poweroff()
    note("original and contact caught up once, receipts drained")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--firmware", type=Path)
    parser.add_argument("--bios", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--rehearse", action="store_true")
    mode.add_argument("--full-day", action="store_true")
    mode.add_argument("--boot-permissions", action="store_true",
                      help="power off and restart one single-disk guest without a TPM")
    args = parser.parse_args()
    require(os.geteuid() != 0, "run unprivileged inside the disposable guest")
    require(bool(args.firmware) == bool(args.bios), "provide both firmware paths or neither")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as work, ExitStack() as stack:
        root = Path(work)
        initramfs(root, args.runner)
        if args.boot_permissions:
            cold_boot(stack, root, args)
            return
        exercise(stack, root, args)
    note("24-hour delivery passed" if args.full_day else "rehearsal passed (short wait only)")


if __name__ == "__main__":
    main()
