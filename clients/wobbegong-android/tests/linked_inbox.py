#!/usr/bin/env python3
"""Run the linked inbox acceptance test on a clean, explicitly named x86-64 emulator."""

import argparse
import base64
from contextlib import ExitStack
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
import build

sys.path.insert(0, str(ROOT / "clients/wobbegong-secure"))
from test_real_browser_e2e import RealBrowserGuiE2ETests

APP = "org.wobbegong.android.test"
DRIVER = "org.wobbegong.inboxtest"


def build_driver(sdk, key, temp):
    tools = sdk / "build-tools/35.0.1"
    jar = sdk / "platforms/android-35/android.jar"
    apk = temp / "driver.apk"
    classes = temp / "classes"
    classes.mkdir()

    def run(*cmd):
        subprocess.run(cmd, check=True, timeout=90)

    run("javac", "--release", "8", "-classpath", jar, "-d", classes, HERE / "LinkedInbox.java")
    run(tools / "d8", "--lib", jar, "--min-api", "26", "--output", temp, *classes.rglob("*.class"))
    run(tools / "aapt2", "link", "-I", jar, "--manifest", HERE / "AndroidManifest.xml", "-o", apk)
    with zipfile.ZipFile(apk, "a") as archive:
        archive.write(temp / "classes.dex", "classes.dex")
        archive.write(HERE / "steps.js", "assets/steps.js")
    run(tools / "apksigner", "sign", "--ks", key, "--ks-pass", "pass:android",
        "--ks-key-alias", "androiddebugkey", apk)
    return apk


def forwarded_emulator(serial):
    host, _, port = serial.partition(":")
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return port == "5555" and any(address in ipaddress.IPv4Network(block) for block in
                                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class Phone:
    def __init__(self, serial, stack, lab_router=None, camera=False, background_inbox=False,
                 host_forwarded=False, full_day=False, detached_check=False, repeat_check=False,
                 background_second_only=False):
        self.serial = serial
        self.command = ["adb", "-s", serial]
        self.stack = stack
        self.lab_router = lab_router
        self.camera = camera
        self.check_camera_pause = camera
        self.background_inbox = background_inbox
        self.background_second_only = background_second_only
        self.host_forwarded = host_forwarded
        self.full_day = full_day
        self.detached_check = detached_check
        self.repeat_check = repeat_check
        self.detached_pid = None

    def adb(self, *args):
        return subprocess.check_output([*self.command, *args], text=True, timeout=60).strip()

    def check_emulator(self):
        if (self.adb("shell", "getprop", "ro.kernel.qemu") != "1"
                or self.adb("shell", "getprop", "ro.product.cpu.abi") != "x86_64"):
            raise RuntimeError("This test requires a disposable x86-64 emulator")
        if self.background_inbox and not self.host_forwarded and not re.fullmatch(r"emulator-[0-9]+", self.serial):
            raise RuntimeError("Use a local emulator or explicitly select host forwarding")
        # ADB must reach the emulator through the host. A session over
        # Android Wi-Fi would lose its control channel when Wi-Fi stops.
        if self.host_forwarded and (
                not self.lab_router or not self.background_inbox or not forwarded_emulator(self.serial)
                or self.adb("shell", "getprop", "ro.hardware") != "ranchu"
                or self.adb("shell", "getprop", "ro.build.type") != "userdebug"
                or self.adb("shell", "getprop", "service.adb.tcp.port") not in ("", "-1")
                or self.adb("shell", "getprop", "persist.adb.tcp.port") not in ("", "-1")
                or self.adb("shell", "settings", "get", "global", "adb_wifi_enabled") != "0"
                or self.adb("shell", "settings", "get", "global", "mobile_data") != "0"):
            raise RuntimeError("Use a host-forwarded lab emulator with wireless debugging and mobile data off")

    def install(self, app, driver):
        self.check_emulator()
        packages = self.adb("shell", "pm", "list", "packages", "-u").splitlines()
        if not packages or any("package:" + p in packages for p in (APP, DRIVER)):
            raise RuntimeError("Use a clean emulator without existing Wobbegong test packages")
        for name, apk in ((APP, app), (DRIVER, driver)):
            if "Success" not in self.adb("install", "-t", "-R", str(apk)):
                raise RuntimeError("Installation failed")
            self.stack.callback(self.adb, "uninstall", name)
        if self.camera:
            self.adb("shell", "pm", "grant", APP, "android.permission.CAMERA")
        if self.background_inbox:
            self.adb("shell", "pm", "grant", APP, "android.permission.POST_NOTIFICATIONS")

    def reverse(self, remote, port):
        self.adb("reverse", "--no-rebind", remote, f"tcp:{port}")
        self.session.callback(self.adb, "reverse", "--remove", remote)

    def start(self, router, *, collecting=False, database=None):
        # Keep the installed vault across process restarts. Each driver owns
        # only its own connection, subprocess and ADB reverse mappings.
        self.session = self.stack.enter_context(ExitStack())
        self.router = router
        if self.lab_router:
            if router != self.lab_router or "tcp:" in self.adb("reverse", "--list"):
                raise RuntimeError("Direct tests need the pinned router and no ADB TCP mappings")
        else:
            pin = re.fullmatch(r"127\.0\.0\.1:(\d+)#[a-zA-Z0-9_-]{43}", router)
            if not pin:
                raise RuntimeError("Expected the loopback fixture router")
            port = int(pin[1])
            self.reverse(f"tcp:{port}", port)
        options = []
        if database:
            if database not in ("snapshot", "restore", "profile_snapshot", "profile_restore") or (
                    self.background_inbox or self.lab_router):
                raise RuntimeError("Database restore requires a stopped foreground fixture")
            options = ["-e", "mode", database]
        if self.detached_check:
            # Android normally force-stops the target when instrumentation
            # finishes. The app must keep its process-local grant instead.
            if not collecting:
                self.adb("shell", "am", "start", "-W", "-n", APP + "/.MainActivity")
                self.adb("shell", "input", "keyevent", "KEYCODE_HOME")
            options = ["--no-restart", "-e", "mode", "collect" if collecting else "detach"]
        # Only test codes travel over this private fixture connection. The normal
        # app uses the separate pinned router for all linked message traffic.
        channel = "wbg_inbox_" + secrets.token_hex(12)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(30)
            self.reverse("localabstract:" + channel, listener.getsockname()[1])
            self.process = self.session.enter_context(subprocess.Popen(
                [*self.command, "shell", "am", "instrument", "-w", *options, "-e", "channel", channel,
                 DRIVER + "/.LinkedInbox"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            ))
            self.session.callback(self.process.terminate)
            connection, _ = listener.accept()
            self.connection = self.session.enter_context(connection)
            connection.settimeout(150 if self.background_inbox else 65)
            self.stream = self.session.enter_context(connection.makefile("rwb"))
            if database:
                line = self.stream.readline(128)
                if not line:
                    self.finish()
                if not line or json.loads(line) != {"database": database}:
                    raise RuntimeError("Could not verify the stopped database operation")
                print("Checking database_" + database, flush=True)

    def stop_for_restart(self):
        # Force-stop the installed test app while the WebView is still open.
        # Its instrumentation dies with it. Discard that interrupted report.
        previous = self.adb("shell", "pidof", APP)
        if not previous.isdecimal() or self.process.poll() is not None:
            raise RuntimeError("Expected one live test app before restart")
        self.adb("shell", "am", "force-stop", APP)
        self.process.communicate(timeout=15)
        self.session.close()
        if self.adb("shell", f"pidof {APP} || [ $? -eq 1 ]"):
            raise RuntimeError("Expected the test app to stop")
        return previous

    def resume_after_stop(self, previous, *, database=None):
        self.start(self.router, database=database)
        # The instrumentation socket can connect while Android is still
        # starting the WebView. Require one distinct process before continuing.
        deadline = time.monotonic() + 5
        while self.process.poll() is None:
            current = self.adb("shell", f"pidof {APP} || [ $? -eq 1 ]")
            if current.isdecimal() and current != previous:
                print("Checking cold_restart", flush=True)
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(0.2)
        raise RuntimeError("Expected one new Android process after restart")

    def restart(self, *, database=None):
        self.resume_after_stop(self.stop_for_restart(), database=database)

    def step_without_router(self, step, **fields):
        # Interrupt only the test router mapping owned by this session.
        # The instrumentation uses its own localabstract connection.
        if self.lab_router:
            raise RuntimeError("Router interruption requires ADB reverse")
        port = self.router.split("#", 1)[0].split(":")[1]
        mapping = f"tcp:{port}"
        self.adb("reverse", "--remove", mapping)
        try:
            return self.step(step, disconnected=True, **fields)
        finally:
            self.adb("reverse", "--no-rebind", mapping, mapping)

    def background(self):
        if self.check_camera_pause:
            self.step("preview")
            self.check_camera_pause = False
        self.adb("shell", "input", "keyevent", "KEYCODE_HOME")

    def notification_posted(self):
        # Match the job's notification key on the device. Never collect
        # other notification keys, titles or text on the host.
        return self.adb("shell", f"cmd notification list | grep -Fq '|{APP}|19411|' "
                        "&& echo posted || echo waiting") == "posted"

    def check_detached_process(self):
        if not self.detached_pid or self.adb("shell", f"pidof {APP} || true") != self.detached_pid:
            raise RuntimeError("Phone process ended during detached check")

    def observe_notification(self, after_alert):
        print("Checking detached_alert", flush=True)
        start = time.monotonic()
        while not self.notification_posted():
            self.check_detached_process()
            if time.monotonic() - start > (960 if self.full_day else 120):
                raise RuntimeError("Phone detached alert timed out")
            time.sleep(2)
        self.check_detached_process()
        print("Observed detached alert after", int(time.monotonic() - start), "seconds", flush=True)
        if self.repeat_check:
            # Keep instrumentation detached and leave the normal 30-minute
            # minimum latency intact. The notification can persist unchanged.
            first = time.monotonic()
            after_alert()
            print("Checking repeat_delivery", flush=True)
            while time.monotonic() - first < 1800:
                time.sleep(min(60, max(0, 1800 - (time.monotonic() - first))))
                self.check_detached_process()
            # Only return a boolean from the guest. The previous completion
            # is now at least 30 minutes old. Allow Android to defer the job.
            while self.adb("shell", f"dumpsys jobscheduler {APP} | "
                           "grep -Eq '^[[:space:]]*-[0-9]+(ms|s)[^ ]*[[:space:]]+STOP: "
                           "#[^ ]+/19411 .*MailboxCheckService app called jobFinished' "
                           "&& echo completed || echo waiting") != "completed":
                self.check_detached_process()
                # Allow one minute for a job started at its 45-minute
                # deadline to finish and for the observer to see the stop.
                if time.monotonic() - first > 46 * 60:
                    raise RuntimeError("Phone repeat check timed out")
                time.sleep(10)
            self.check_detached_process()
            print("Observed second check after", int(time.monotonic() - first), "seconds", flush=True)
        self.start(self.router, collecting=True)
        self.check_detached_process()

    def reopen_sealed_copy(self, key, account, peer, other=None, *, sibling=False, after_alert=None):
        if not self.background_inbox or not self.lab_router:
            raise RuntimeError("A background test needs a dedicated lab emulator")
        if self.detached_check:
            self.observe_notification(after_alert)
        previous_timeout = self.connection.gettimeout()
        try:
            if self.full_day:
                self.connection.settimeout(16 * 60 + 30)
            copies = 2 if other and not self.background_second_only else 1
            self.step("alert", copies=copies, fullWindow=self.full_day, repeated=self.repeat_check)
        finally:
            self.connection.settimeout(previous_timeout)
        self.check_emulator()
        # Keep the driver's local socket. Remove the phone's Wi-Fi route
        # before relaunching so an ordinary live check cannot pass this test.
        try:
            self.adb("shell", "cmd", "wifi", "set-wifi-enabled", "disabled")
            self.step("saved", key=key, account=account, peer=peer, other=other,
                      sibling=sibling, detached=self.detached_check, repeated=self.repeat_check)
        finally:
            self.adb("shell", "cmd", "wifi", "set-wifi-enabled", "enabled")
        self.step("reconnect", peer=peer, sibling=sibling, repeated=self.repeat_check)
        if other:
            self.step("reconnect_second", peer=other)

    def tap_linked_alert(self):
        # Android can freeze the app behind the shade. Match the exact
        # notification on the emulator. Only its bounds may leave the device.
        self.check_emulator()
        self.adb("shell", "cmd", "statusbar", "expand-notifications")
        try:
            for _ in range(3):
                bounds = self.adb("shell", r"""
                    set -e
                    umask 077
                    file=$(mktemp /data/local/tmp/wbg-shade.XXXXXXXX)
                    trap 'rm -- "$file"' EXIT
                    uiautomator dump "$file" >/dev/null
                    tr '<' '\n' < "$file" | grep '^node ' |
                        grep -F 'package="com.android.systemui"' |
                        grep -F 'text="Activity may be waiting. Open Wobbegong to check."' |
                        sed -n 's/.* bounds="\([][0-9,]*\)".*/\1/p'
                """)
                match = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds)
                if match and self.notification_posted():
                    x, y, right, bottom = map(int, match.groups())
                    if right > x and bottom > y:
                        self.adb("shell", "input", "tap", str((x + right) // 2), str((y + bottom) // 2))
                        return
            raise RuntimeError("Phone check failed at alert_target")
        finally:
            self.adb("shell", "cmd", "statusbar", "collapse")

    def step(self, step, **fields):
        print("Checking", step, flush=True)
        if not self.camera:
            fields.pop("qr", None)
        if self.background_second_only and step in ("schedule", "saved"):
            if not fields.get("other"):
                raise RuntimeError("The selective background check requires two chats")
            fields["secondOnly"] = True
        if step == "schedule" and self.detached_check:
            fields["detached"] = True
            self.detached_pid = self.adb("shell", "pidof", APP)
            if not self.detached_pid.isdecimal():
                raise RuntimeError("Expected one test process before scheduling")
        self.stream.write(json.dumps(dict(step=step, router=self.router, **fields)).encode() + b"\n")
        self.stream.flush()
        if step == "saved" and fields.get("sibling") and self.detached_check:
            if self.stream.readline(128) != b'{"tap":true}\n':
                raise RuntimeError("Phone check failed at alert_monitor")
            print("Checking alert_tap", flush=True)
            self.tap_linked_alert()
        line = self.stream.readline(1024 * 1024)
        if not line:
            self.finish()
            raise RuntimeError("Phone stopped before completing " + step)
        result = json.loads(line)
        if result.get("ok") is not True:
            stage = result.get("stage", "")
            raise RuntimeError("Phone check failed at " + (stage if re.fullmatch("[a-z_]{1,24}", stage) else step))
        if step == "schedule" and self.detached_check:
            self.finish()
            self.session.close()
            self.check_detached_process()
            if self.notification_posted():
                raise RuntimeError("Phone alert preceded driver detachment")
            print("Checking driver_detached", flush=True)
        if step in ("request", "relink_request"):
            for image, expected in (("image", result["code"]),
                                    ("device_image", "WBG-LINK-DEVICE-1:" + result["key"])):
                scan = subprocess.run(["zbarimg", "--quiet", "--raw", "-"], timeout=10,
                                      input=base64.b64decode(result.pop(image)), capture_output=True)
                if scan.returncode or scan.stdout.strip() != expected.encode():
                    raise RuntimeError("The phone QR did not reproduce its " + image)
                if image == "device_image":
                    result["device_code"] = scan.stdout.strip().decode("ascii")
        return result

    def finish(self):
        report, _ = self.process.communicate(timeout=15)
        if self.process.returncode or b"INSTRUMENTATION_RESULT: inbox=passed" not in report:
            labels = re.findall(rb"INSTRUMENTATION_RESULT: (?:inbox|reason)=([a-zA-Z]{1,40})", report)
            raise RuntimeError("Instrumentation failed " + " ".join(label.decode() for label in labels))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--camera", action="store_true", help="exercise the rear camera and decode desktop QR images")
    parser.add_argument("--share-multiple", action="store_true",
                        help="share two conversations in one transfer and sync both independently after restart")
    recovery = parser.add_mutually_exclusive_group()
    recovery.add_argument("--linked-replies", action="store_true",
                          help="exchange replies with a linked Linux profile while the original is off")
    parser.add_argument("--mixed-activity", action="store_true",
                        help="check two chats offline after a text and a linked reply arrive in the same chat")
    parser.add_argument("--interrupt-waits", action="store_true",
                        help="stop the disposable router after delivery and during the second inbox wait")
    parser.add_argument("--interrupt-send", action="store_true",
                        help="interrupt a reviewed send, recover its first receipt and send only the remaining draft")
    recovery.add_argument("--recover-expired", action="store_true",
                          help="check two expired replies and one missed approval in a single 15-minute window")
    recovery.add_argument("--recover-setup-pair", action="store_true",
                          help="retry two disconnected requests and renew both after one real approval window")
    recovery.add_argument("--renew-across-expiry", action="store_true",
                          help="retry two pending renewals after both former inboxes expire, then restart before setup")
    recovery.add_argument("--history-inboxes", action="store_true",
                          help="receive with a draft held and renew two inboxes using only saved history addresses")
    parser.add_argument("--switch-saved-routers", action="store_true",
                        help="with --history-inboxes, switch between inbox and history shortcuts without reopening")
    recovery.add_argument("--restore-link", action="store_true",
                          help="restore a withdrawn two-chat database and enroll a fresh ID with one chat")
    recovery.add_argument("--restore-profile", action="store_true",
                          help="restore the entire old phone vault after revocation and restart both desktops")
    recovery.add_argument("--recover-history", action="store_true",
                          help="only resume two incomplete shared histories across a forced restart")
    recovery.add_argument("--recover-manual", action="store_true",
                          help="continue a private history transfer across a forced restart without a sync grant")
    expiry = parser.add_mutually_exclusive_group()
    expiry.add_argument("--expire-reply", action="store_true",
                        help="wait for a real 15-minute inbox expiry with a pending reply and the app stopped")
    expiry.add_argument("--review-expiry", action="store_true",
                        help="keep a queued reply editor open through the real 15-minute inbox deadline")
    parser.add_argument("--routed-renewal", action="store_true",
                        help="stop the app during renewal and fetch the confirmation over the pinned router")
    parser.add_argument("--routed-request", action="store_true",
                        help="retry a renewal request after restarting the phone and original desktop")
    parser.add_argument("--routed-approval", action="store_true",
                        help="route first inbox setup and renewal for the shared chat with separate owner and contact approval")
    parser.add_argument("--miss-signals", action="store_true",
                        help="stop the phone through both one-minute windows and retry from the contact's review")
    parser.add_argument("--group-renewal", action="store_true",
                        help="renew two ready inboxes together with independent approvals after group setup")
    parser.add_argument("--full-day", action="store_true",
                        help="use 24 hours plus 15 minutes for renewal or compare unequal day-long sharing windows")
    parser.add_argument("--background-inbox", action="store_true",
                        help="schedule sealed mail and temporarily disable Wi-Fi on a dedicated emulator")
    parser.add_argument("--background-second-only", action="store_true",
                        help="check two inboxes now but schedule sealed mail only for the second")
    parser.add_argument("--detached-check", action="store_true",
                        help="end instrumentation while waiting for a background alert on a --no-restart emulator")
    parser.add_argument("--repeat-check", action="store_true",
                        help="send again after the alert and wait for the next automatic check (up to 46 minutes)")
    parser.add_argument("--host-forwarded-emulator", action="store_true",
                        help="use a private lab host's emulator ADB port for the background check")
    parser.add_argument("--lab-router", type=Path, help="pin file for a running disposable private router")
    parser.add_argument("--debug-key", type=Path, default=ROOT / "target/android-signing/debug.keystore")
    args = parser.parse_args()
    if args.background_second_only and not (args.background_inbox and args.share_multiple):
        parser.error("--background-second-only requires --background-inbox and --share-multiple")
    if args.mixed_activity and (not args.linked_replies or not args.full_day or args.background_inbox or args.lab_router):
        parser.error("--mixed-activity requires --linked-replies --full-day with the local ADB reverse router")
    if args.interrupt_waits and not args.mixed_activity:
        parser.error("--interrupt-waits requires --mixed-activity")
    if args.detached_check and not args.background_inbox:
        parser.error("--detached-check requires --background-inbox")
    if args.repeat_check and (not args.detached_check or not args.full_day
                              or args.linked_replies or args.share_multiple):
        parser.error("--repeat-check needs one inbox with --detached-check and --full-day")
    args.expire_reply = args.expire_reply or args.review_expiry
    if args.linked_replies and any((args.share_multiple, args.expire_reply, args.miss_signals,
                                   args.routed_approval, args.routed_request, args.routed_renewal,
                                   args.group_renewal, args.camera)):
        parser.error("--linked-replies uses two separately approved inboxes for the same chat")
    restore = args.restore_link or args.restore_profile
    if restore and args.camera:
        parser.error("Restore checks use a private fixture transfer without camera access")
    if args.switch_saved_routers and not args.history_inboxes:
        parser.error("--switch-saved-routers requires --history-inboxes")
    if args.interrupt_send and not args.history_inboxes:
        parser.error("--interrupt-send requires --history-inboxes")
    paired = args.recover_setup_pair or args.renew_across_expiry or args.history_inboxes
    if (paired or restore) and any((args.share_multiple, args.expire_reply, args.miss_signals,
                                       args.routed_approval, args.routed_request, args.routed_renewal,
                                       args.full_day, args.group_renewal, args.background_inbox, args.lab_router)):
        parser.error("This recovery mode runs its own two-chat setup over ADB reverse")
    if args.recover_expired and any((args.share_multiple, args.expire_reply, args.miss_signals,
                                     args.routed_approval, args.routed_request, args.routed_renewal,
                                     args.full_day, args.group_renewal, args.background_inbox)):
        parser.error("--recover-expired runs its own three-chat setup and renewal")
    if (args.recover_history or args.recover_manual) and any((
        args.background_inbox, args.routed_request, args.routed_approval,
        args.routed_renewal, args.full_day, args.expire_reply,
    )):
        parser.error("History recovery stops before inbox setup and cannot test inbox options")
    if args.recover_manual and args.share_multiple:
        parser.error("--recover-manual transfers a single conversation")
    if args.miss_signals and not (args.share_multiple and args.routed_approval):
        parser.error("--miss-signals requires --share-multiple and --routed-approval")
    if args.group_renewal:
        if not (args.share_multiple and args.routed_approval):
            parser.error("--group-renewal requires --share-multiple and --routed-approval")
        if args.expire_reply or args.miss_signals:
            parser.error("Group renewal needs both confirmations within a minute and replaces both short grants")
    if args.expire_reply and (not args.share_multiple or args.background_inbox):
        parser.error("Reply expiry needs --share-multiple and a foreground-only run")
    if args.host_forwarded_emulator:
        if not args.background_inbox or not args.lab_router or not forwarded_emulator(args.serial):
            parser.error("Host forwarding requires a private IPv4:5555 serial, --lab-router and --background-inbox")
    elif args.background_inbox and (not args.lab_router or not re.fullmatch(r"emulator-[0-9]+", args.serial)):
        parser.error("--background-inbox requires a local disposable emulator and --lab-router")
    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        driver = build_driver(args.sdk, args.debug_key, temp)
        tools = args.sdk / "build-tools/35.0.1"
        manifest = subprocess.check_output([tools / "aapt2", "dump", "badging", args.apk])
        if not manifest.startswith(("package: name='" + APP + "'").encode()):
            raise RuntimeError("Expected a Wobbegong debug APK")

        def signer(path):
            info = subprocess.check_output([tools / "apksigner", "verify", "--print-certs", path])
            return re.findall(rb"certificate SHA-256 digest: ([a-f0-9]{64})", info)

        signatures = signer(driver)
        if len(signatures) != 1 or signer(args.apk) != signatures:
            raise RuntimeError("The app and test driver must have the same debug signer")
        with zipfile.ZipFile(args.apk) as archive:
            inventory = json.loads(archive.read(build.BUILD_INVENTORY))
        pin = build.lab_router(args.lab_router, inventory["abis"], False)
        if inventory.get("lab_router_sha256") != build.lab_router_digest(pin):
            raise RuntimeError("The APK and fixture must use the same router configuration")
        phone = Phone(args.serial, stack, pin, camera=args.camera, background_inbox=args.background_inbox,
                      host_forwarded=args.host_forwarded_emulator, full_day=args.full_day,
                      detached_check=args.detached_check, repeat_check=args.repeat_check,
                      background_second_only=args.background_second_only)
        phone.install(args.apk, driver)
        case = RealBrowserGuiE2ETests("test_desktop_linked_inbox")
        case.setUp()
        stack.callback(case.tearDown)
        case.exercise_linked_inbox(
            phone, full_day=args.full_day, share_multiple=args.share_multiple or args.recover_history
            or args.recover_expired or paired or restore,
            restore_profile=args.restore_profile, history_inboxes=args.history_inboxes,
            switch_saved_routers=args.switch_saved_routers, interrupt_send=args.interrupt_send,
            recover_setup_pair=paired, renew_across_expiry=args.renew_across_expiry, restore_link=args.restore_link,
            linked_replies=args.linked_replies, mixed_activity=args.mixed_activity,
            interrupt_waits=args.interrupt_waits,
            recover_expired=args.recover_expired,
            recover_history=args.recover_history, recover_manual=args.recover_manual,
            expire_reply=args.expire_reply, review_expiry=args.review_expiry,
            miss_signals=args.miss_signals, group_renewal=args.group_renewal,
            routed_renewal=args.routed_renewal or args.routed_approval,
            routed_request=args.routed_request or args.routed_approval, routed_approval=args.routed_approval,
        )
        phone.finish()
    if args.background_second_only:
        print("Only the selected inbox had new mail offline. Both chats caught up once after reconnecting.")
    elif args.linked_replies:
        print("Linked replies on Android and Linux passed")
    elif args.restore_profile:
        print("Restored phone vault excluded after desktop restarts and locked again")
    elif args.restore_link:
        print("Restored revocation and fresh Android enrollment passed")
    elif args.history_inboxes:
        print("History router receive, held draft and paired renewal passed")
    elif args.renew_across_expiry:
        print("Paired renewal after expiry and separate receive-only setup passed")
    elif args.recover_setup_pair:
        print("Grouped inbox retry and missed approval recovery on Android passed")
    elif args.recover_expired:
        print("Expired inbox recovery on Android passed")
    elif args.recover_manual:
        print("Manual history recovery on Android passed")
    else:
        print("Shared history recovery on Android passed" if args.recover_history else "Linked inbox on Android passed")


if __name__ == "__main__":
    main()
