#!/usr/bin/env python3
"""Run linked inbox acceptance on one or two explicitly named, clean x86-64 emulators."""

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
import xml.etree.ElementTree as ET
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
import build

sys.path.insert(0, str(ROOT / "clients/wobbegong-secure"))
from test_real_browser_e2e import RealBrowserGuiE2ETests

APP = "org.wobbegong.android.test"
DRIVER = "org.wobbegong.inboxtest"


def build_driver(sdk, key, temp, package):
    tools = sdk / "build-tools/35.0.1"
    jar = sdk / "platforms/android-35/android.jar"
    apk = temp / "driver.apk"
    classes = temp / "classes"
    classes.mkdir()

    def run(*cmd):
        subprocess.run(cmd, check=True, timeout=90)

    run("javac", "--release", "8", "-classpath", jar, "-d", classes, HERE / "LinkedInbox.java")
    run(tools / "d8", "--lib", jar, "--min-api", "26", "--output", temp, *classes.rglob("*.class"))
    ET.register_namespace("android", build.ANDROID[1:-1])
    manifest = ET.parse(HERE / "AndroidManifest.xml")
    manifest.find("instrumentation").set(build.ANDROID + "targetPackage", package)
    manifest.write(temp / "AndroidManifest.xml", encoding="utf-8", xml_declaration=True)
    run(tools / "aapt2", "link", "-I", jar, "--manifest", temp / "AndroidManifest.xml", "-o", apk)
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
                 background_second_only=False, background_reviewed_reply=False, four_texts=False,
                 interrupt_background=False, expect_lost_response=False, charge_before_check=False,
                 search_setup=False):
        self.serial = serial
        self.search_setup = search_setup
        self.command = ["adb", "-s", serial]
        self.stack = stack
        self.lab_router = lab_router
        self.app = build.LAB_PACKAGE if lab_router else APP
        self.camera = camera
        self.check_camera_pause = camera
        self.background_inbox = background_inbox
        self.background_second_only = background_second_only
        self.background_reviewed_reply = background_reviewed_reply
        self.interrupt_background = interrupt_background
        self.expect_lost_response = expect_lost_response
        self.charge_before_check = charge_before_check
        self.host_forwarded = host_forwarded
        self.full_day = full_day
        self.detached_check = detached_check
        self.repeat_check = repeat_check
        self.extra_texts = ["Second while locked", "Third while locked", "Fourth while locked"] if four_texts else []
        self.detached_pid = None
        self.linked_user = None
        self.linked_user_started = False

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
        if self.background_inbox:
            # The emulator can have Wi-Fi enabled but no access point.
            # Fail before installing either APK or creating another user.
            address = ipaddress.IPv4Address(self.lab_router.split(":", 1)[0])
            route = self.adb("shell", f"ip -4 route get {address} 2>/dev/null | grep -qw wlan0 "
                             "&& echo wifi || echo unavailable")
            if route != "wifi":
                raise RuntimeError("Connect the emulator to Wi-Fi with a route to the lab router first")
        packages = self.adb("shell", "pm", "list", "packages", "-u").splitlines()
        if not packages or any("package:" + p in packages for p in (self.app, DRIVER)):
            raise RuntimeError("Use a clean emulator without existing Wobbegong test packages")
        for name, apk in ((self.app, app), (DRIVER, driver)):
            if "Success" not in self.adb("install", "-t", "-R", str(apk)):
                raise RuntimeError("Installation failed")
            self.stack.callback(self.adb, "uninstall", name)
        if self.camera:
            self.adb("shell", "pm", "grant", self.app, "android.permission.CAMERA")
        if self.background_inbox:
            self.adb("shell", "pm", "grant", self.app, "android.permission.POST_NOTIFICATIONS")

    def create_linked_user(self):
        # Only on the explicitly selected clean emulator. Keep the accounts
        # in separate Android sandboxes. Never copy app data between users.
        self.check_emulator()
        if (self.adb("shell", "am", "get-current-user") != "0"
                or self.adb("shell", "pm", "list", "users").count("UserInfo{") != 1):
            raise RuntimeError("Android pair requires a single clean Owner user")
        created = self.adb("shell", "pm", "create-user", "WobbegongTest")
        result = re.fullmatch(r"Success: created user id (\d+)", created)
        if not result or int(result[1]) < 10:
            raise RuntimeError("Could not identify the newly created test user")
        self.linked_user = result[1]
        self.stack.callback(self.remove_linked_user)
        for package in (self.app, DRIVER):
            self.adb("shell", "cmd", "package", "install-existing", "--user", self.linked_user, package)
        if self.camera:
            self.adb("shell", "pm", "grant", "--user", self.linked_user, self.app, "android.permission.CAMERA")
        if self.background_inbox:
            self.adb("shell", "pm", "grant", "--user", self.linked_user, self.app, "android.permission.POST_NOTIFICATIONS")
        self.adb("shell", "settings", "--user", self.linked_user, "put", "secure", "user_setup_complete", "1")
        # The new user's default minute of inactivity can suspend the
        # WebView during enrollment. Only adjust the disposable user's timer.
        self.adb("shell", "settings", "--user", self.linked_user, "put", "system", "screen_off_timeout", "900000")

    def switch_user(self, user):
        if self.adb("shell", "am", "get-current-user") != user:
            self.adb("shell", "am", "switch-user", user)
        # A fresh Android profile can still be initializing after 30s
        # on a cold emulator. Only the first unlock needs the extra time.
        first_start = user == self.linked_user and not self.linked_user_started
        deadline = time.monotonic() + (120 if first_start else 30)
        while time.monotonic() < deadline:
            if (self.adb("shell", "am", "get-current-user") == user
                    and self.adb("shell", "am", "get-started-user-state", user) == "RUNNING_UNLOCKED"
                    and self.adb("shell", "cmd", "user", "is-user-visible", user) == "true"):
                self.adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
                self.adb("shell", "wm", "dismiss-keyguard")
                if first_start:
                    self.linked_user_started = True
                return
            time.sleep(0.5)
        raise RuntimeError("Test user did not unlock")

    def remove_linked_user(self):
        self.switch_user("0")
        self.adb("shell", "am", "stop-user", "-w", "-f", self.linked_user)
        self.adb("shell", "pm", "remove-user", "--wait", self.linked_user)
        if self.adb("shell", "pm", "list", "users").count("UserInfo{") != 1:
            raise RuntimeError("Check temporary Android user cleanup")

    def reverse(self, remote, port):
        self.adb("reverse", "--no-rebind", remote, f"tcp:{port}")
        self.session.callback(self.adb, "reverse", "--remove", remote)

    def start(self, router, *, collecting=False, database=None, share=None):
        # Keep the installed vault across process restarts. Each driver owns
        # only its own connection, subprocess and ADB reverse mappings.
        self.session = self.stack.enter_context(ExitStack())
        self.router = router
        if self.lab_router:
            if router != self.lab_router or "tcp:" in self.adb("reverse", "--list"):
                raise RuntimeError("Direct tests need the pinned router and no ADB TCP mappings")
        elif router is not None:
            pin = re.fullmatch(r"127\.0\.0\.1:(\d+)#[a-zA-Z0-9_-]{43}", router)
            if not pin:
                raise RuntimeError("Expected the loopback fixture router")
            port = int(pin[1])
            self.reverse(f"tcp:{port}", port)
        options = ["--user", "current"] if self.linked_user else []
        if share is not None:
            if share not in ("reply", "followup") or database or self.detached_check or collecting:
                raise RuntimeError("A shared draft requires a fresh foreground launch")
            options = ["-e", "mode", "shared_" + share]
        if database:
            if database not in ("snapshot", "restore", "profile_snapshot", "profile_restore") or (
                    self.background_inbox or self.lab_router):
                raise RuntimeError("Database restore requires a stopped foreground fixture")
            options = ["-e", "mode", database]
        # Preserve the scheduled process through detachment and collection.
        # A later cold restart has already killed that process. Let the
        # driver launch once instead of sending a loading WebView to Home.
        if self.detached_check and (collecting or self.detached_pid is None):
            if not collecting:
                self.adb("shell", "am", "start", "-W", "-n", self.app + "/" + APP + ".MainActivity")
                # am start -W can return on the loading screen. Sending Home
                # while the cold WebView constructor owns the UI thread can
                # time out Android's focus change before the driver attaches.
                deadline = time.monotonic() + 30
                probe = (f"dumpsys activity top | awk -v pkg={self.app}/ '"
                         '$1 == "ACTIVITY" {app = index($2, pkg) == 1} '
                         'app && index($0, "android.webkit.WebView{") {ready = 1} '
                         'END {if (ready) print "ready"}\'')
                while self.adb("shell", probe) != "ready":
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Phone check failed at detached_webview")
                    time.sleep(0.5)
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
            # The first reply can include cold startup plus a 65-second history step.
            connection.settimeout(150 if self.background_inbox else 110)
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
        previous = self.adb("shell", "pidof", self.app)
        if not previous.isdecimal() or self.process.poll() is not None:
            raise RuntimeError("Expected one live test app before restart")
        self.adb("shell", "am", "force-stop", self.app)
        self.process.communicate(timeout=15)
        self.session.close()
        if self.adb("shell", f"pidof {self.app} || [ $? -eq 1 ]"):
            raise RuntimeError("Expected the test app to stop")
        return previous

    def resume_after_stop(self, previous, *, database=None, share=None):
        self.start(self.router, database=database, share=share)
        # The instrumentation socket can connect while Android is still
        # starting the WebView. Require one distinct process before continuing.
        deadline = time.monotonic() + 5
        while self.process.poll() is None:
            current = self.adb("shell", f"pidof {self.app} || [ $? -eq 1 ]")
            if current.isdecimal() and current != previous:
                print("Checking cold_restart", flush=True)
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(0.2)
        raise RuntimeError("Expected one new Android process after restart")

    def restart(self, *, database=None, share=None):
        self.resume_after_stop(self.stop_for_restart(), database=database, share=share)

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

    def background(self, *, after_revocation=False):
        if self.check_camera_pause and not after_revocation:
            self.step("preview")
            self.check_camera_pause = False
        self.adb("shell", "input", "keyevent", "KEYCODE_HOME")

    def back(self):
        self.adb("shell", "input", "keyevent", "KEYCODE_BACK")

    def notification_posted(self):
        # Match the job's notification key on the device. Never collect
        # other notification keys, titles or text on the host.
        return self.adb("shell", f"cmd notification list | grep -Fq '|{self.app}|19411|' "
                        "&& echo posted || echo waiting") == "posted"

    def check_detached_process(self):
        if not self.detached_pid or self.adb("shell", f"pidof {self.app} || true") != self.detached_pid:
            raise RuntimeError("Phone process ended during detached check")

    def interrupt_check(self):
        # Timeout only this installed fixture's active job during the initial
        # grace period. A queued job or a process restart proves nothing.
        self.check_emulator()
        job = ["-u", "0", self.app, "19411"]
        # Once Android retires this job, get-job-state can return a
        # nonzero status. The unlock below must still prove interruption.
        def active():
            return "active" in self.adb(
                "shell", "cmd jobscheduler get-job-state " + " ".join(job) + " 2>/dev/null || true"
            ).split()

        limit = time.monotonic() + 12
        while not active():
            if time.monotonic() > limit:
                raise RuntimeError("Phone check failed at job_not_active")
            time.sleep(0.2)
        self.check_detached_process()
        self.adb("shell", "cmd", "jobscheduler", "timeout", *job)
        while active():
            if time.monotonic() > limit:
                raise RuntimeError("Phone check failed at job_not_stopped")
            time.sleep(0.2)
        self.check_detached_process()
        if self.notification_posted():
            raise RuntimeError("Phone check failed at premature_alert")
        print("Checking job_interrupted", flush=True)

    def lower_battery(self):
        self.check_emulator()
        if (not re.fullmatch(r"emulator-[0-9]+", self.serial)
                or "UPDATES STOPPED" in self.adb("shell", "dumpsys", "battery")):
            raise RuntimeError("Use a local emulator without a battery override")
        self.battery_reset = self.stack.enter_context(ExitStack())
        self.battery_reset.callback(self.adb, "shell", "dumpsys", "battery", "reset")
        self.adb("shell", "dumpsys", "battery", "unplug")
        self.adb("shell", "dumpsys", "battery", "set", "level", "5")

    def observe_notification(self, after_alert):
        print("Checking detached_alert", flush=True)
        start = time.monotonic()
        if self.charge_before_check:
            # Both senders have queued mail. Stay below the threshold past
            # the first 20 seconds, then allow Android to run the job itself.
            time.sleep(25)
            self.check_detached_process()
            state = self.adb("shell", "cmd", "jobscheduler", "get-job-state", "-u", "0", self.app, "19411")
            if state != "waiting" or self.notification_posted():
                raise RuntimeError("Phone check failed at low_battery_wait")
            self.battery_reset.close()
            print("Checking power_restored", flush=True)
        while not self.notification_posted():
            self.check_detached_process()
            if time.monotonic() - start > (960 if self.full_day else 120):
                raise RuntimeError("Phone detached alert timed out. Check the Android job and whether "
                                   "the pinned managed router allows mailbox copies.")
            time.sleep(2)
        self.check_detached_process()
        print("Observed detached alert after", int(time.monotonic() - start), "seconds", flush=True)
        rejected = False
        if self.repeat_check:
            # Keep instrumentation detached and leave the normal 30-minute
            # minimum latency intact. The notification can persist unchanged.
            first = time.monotonic()
            after_alert()
            print("Checking repeat_delivery", flush=True)
            while time.monotonic() - first < 1800:
                time.sleep(min(60, max(0, 1800 - (time.monotonic() - first))))
                self.check_detached_process()
            # Only return a fixed status from the guest. The previous check
            # is at least 30 minutes old. A rejected start is terminal for
            # this one-shot job, so don't wait out the rest of the window.
            while True:
                outcome = self.adb("shell", f"dumpsys jobscheduler {self.app} | "
                                   "grep -E '^[[:space:]]*-[0-9]+(ms|s)[^ ]*[[:space:]]+STOP: "
                                   "#[^ ]+/19411 .*MailboxCheckService ' | tail -1 | "
                                   "sed -n -e '/ app called jobFinished$/s/.*/completed/p' "
                                   "-e '/ onStartJob returned false$/s/.*/rejected/p'")
                if outcome == "completed":
                    break
                if outcome == "rejected":
                    print("Checking repeat_start_rejected", flush=True)
                    rejected = True
                    break
                self.check_detached_process()
                # Allow one minute for a job started at its 45-minute
                # deadline to finish and for the observer to see the stop.
                if time.monotonic() - first > 46 * 60:
                    raise RuntimeError("Phone repeat check timed out")
                time.sleep(10)
            self.check_detached_process()
            if not rejected:
                print("Observed second check after", int(time.monotonic() - first), "seconds", flush=True)
        self.start(self.router, collecting=True)
        self.check_detached_process()
        return rejected

    def reopen_sealed_copy(self, key, account, peer, other=None, *, sibling=False, after_alert=None,
                           review_receipts=None):
        if not self.background_inbox or not self.lab_router:
            raise RuntimeError("A background test needs a dedicated lab emulator")
        if self.interrupt_background:
            review_receipts(False)
            self.start(self.router, collecting=True)
            self.check_detached_process()
            self.step("interrupted", key=key, account=account, peer=peer, other=other)
            self.step("reconnect", peer=peer, receiptPeer=other)
            review_receipts(True)
            self.step("remove_held", peer=peer)
            self.step("reconnect", peer=peer)
            self.step("reconnect_second", peer=other, interrupted=True)
            return
        rejected = self.detached_check and self.observe_notification(after_alert)
        tap_after_alert = self.detached_check and (self.repeat_check or self.expect_lost_response)
        previous_timeout = self.connection.gettimeout()
        try:
            if self.full_day:
                self.connection.settimeout(16 * 60 + 30)
            copies = 2 if other and not (self.background_second_only or self.expect_lost_response) else 1
            self.step("alert", copies=copies, fullWindow=self.full_day,
                      repeated=self.repeat_check and not rejected, tapAfterAlert=tap_after_alert)
        finally:
            self.connection.settimeout(previous_timeout)
        self.check_emulator()
        # Keep the driver's local socket. Remove the phone's Wi-Fi route
        # before relaunching so an ordinary live check cannot pass this test.
        try:
            self.adb("shell", "cmd", "wifi", "set-wifi-enabled", "disabled")
            if tap_after_alert:
                # The driver may be frozen. Verify offline on the host
                # before tapping, then verify it again inside the driver.
                deadline = time.monotonic() + 12
                while self.adb("shell", "dumpsys connectivity | grep -q '^Active default network: none$' "
                               "&& echo offline || echo waiting") != "offline":
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Phone check failed at offline_before_tap")
                    time.sleep(0.25)
                print("Checking offline_alert_tap", flush=True)
                self.tap_linked_alert()
            if rejected:
                # Inspect only the fixed interruption warning after local
                # unlock. A failed repeat must never count as a delivery.
                self.step("saved", key=key, account=account, repeatRejected=True, fromAlert=tap_after_alert)
                raise RuntimeError("Phone check failed at repeat_start_rejected")
            later = ["After the first alert"] if self.repeat_check else self.extra_texts
            other_later = ["Second chat after the alert"] if other and self.repeat_check else []
            self.step("saved", key=key, account=account, peer=peer, other=other,
                      sibling=sibling, detached=self.detached_check, later=later, otherLater=other_later,
                      secondary=bool(self.linked_user),
                      lostResponse=self.expect_lost_response, fromAlert=tap_after_alert,
                      separateReceipts=self.charge_before_check)
            if review_receipts:
                review_receipts(False)
        finally:
            self.adb("shell", "cmd", "wifi", "set-wifi-enabled", "enabled")
        if self.linked_user:
            # Reading offline must leave a separate receipt reminder after relock.
            self.restart()
            self.step("reconnect", secondary=True, key=key, account=account, peer=peer)
            if review_receipts:
                review_receipts(True)
            return
        if review_receipts:
            if self.charge_before_check:
                self.step("reconnect", peer=other, remaining=peer)
                review_receipts(False, second_only=True)
                self.step("reconnect", peer=peer, lastReceipt=True)
            else:
                self.step("reconnect", peer=peer, receiptPeer=other)
            review_receipts(True)
            self.step("remove_held", peer=peer, edited=not self.expect_lost_response)
        self.step("reconnect", peer=peer, sibling=sibling, later=later, excluded=other_later)
        if other:
            self.step("reconnect_second", peer=other, later=other_later, excluded=later)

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
        if self.search_setup and step in ("resume", "start", "renew_group", "fetch_group"):
            fields["searchSetup"] = True
        pick_private_pin = step == "resume" and self.lab_router and not fields.get("routed")
        if pick_private_pin:
            fields["pickPrivatePin"] = True
        if not self.camera:
            fields.pop("qr", None)
        if step == "unsaved_pair" and self.background_second_only:
            # Both previews are still short. The main chat is renewed
            # before the later, selective background check.
            fields["shortWait"] = True
        if self.background_second_only and step in ("schedule", "saved"):
            if not fields.get("other"):
                raise RuntimeError("The selective background check requires two chats")
            fields["secondOnly"] = True
        if step == "schedule" and self.background_reviewed_reply:
            if not fields.get("afterReply"):
                raise RuntimeError("Expected the single-chat reply before scheduling")
            fields["reviewedReply"] = True
        if step == "schedule" and self.detached_check:
            if self.charge_before_check:
                self.lower_battery()
                fields["lowBattery"] = True
            fields["detached"] = True
            self.detached_pid = self.adb("shell", "pidof", self.app)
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
        if pick_private_pin:
            return self.step("privatepin", **fields)
        if step == "schedule" and self.detached_check:
            self.finish()
            self.session.close()
            self.check_detached_process()
            if self.notification_posted():
                raise RuntimeError("Phone alert preceded driver detachment")
            print("Checking driver_detached", flush=True)
            if self.interrupt_background:
                self.interrupt_check()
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
            if b"WindowNotFocusedException" in labels:
                raise RuntimeError("Test app lost input focus before a tap. Check the emulator for a system dialog.")
            raise RuntimeError("Instrumentation failed " + " ".join(label.decode() for label in labels))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--camera", action="store_true", help="exercise the rear camera and decode desktop QR images")
    parser.add_argument("--notice-qr", action="store_true",
                        help="scan a private renewal confirmation and a different chat's stop notice")
    parser.add_argument("--share-multiple", action="store_true",
                        help="share two chats, or with --android-pair copy two contacts and approve only one inbox")
    parser.add_argument("--private-group", action="store_true",
                        help="with --android-pair request two inboxes together and resume across restarts")
    parser.add_argument("--choose-inboxes", action="store_true",
                        help="with --private-group copy five contacts and select only two inboxes")
    recovery = parser.add_mutually_exclusive_group()
    recovery.add_argument("--recover-private-setup", action="store_true",
                          help="with --lab-router let two private requests lapse, restart and renew both")
    recovery.add_argument("--android-pair", action="store_true",
                          help="link a temporary second Android user or the emulator named by --linked-serial")
    parser.add_argument("--linked-serial", help="with --android-pair use a second clean emulator for the linked app")
    parser.add_argument("--new-messages-only", action="store_true",
                        help="with --camera link two chats to a Linux original without copying history, "
                             "or skip the contact copy with --android-pair")
    parser.add_argument("--contact-list", action="store_true",
                        help="with --camera --new-messages-only enter the Linux contact list and recover both codes after restart")
    parser.add_argument("--group-qr", action="store_true",
                        help="with --private-group --new-messages-only scan both IDs in one QR and reorder approvals")
    parser.add_argument("--private-renewal", action="store_true",
                        help="with --group-qr renew both inboxes by private QR before replying and revoking")
    parser.add_argument("--recover-renewals", action="store_true",
                        help="with --private-renewal restart the linked app before sharing either renewal code")
    recovery.add_argument("--phone-owner", action="store_true",
                          help="approve an offline Linux link, recover the QR after an Android restart and revoke")
    recovery.add_argument("--phone-owner-inbox", action="store_true",
                          help="test Android as both owner and contact with separate linked Linux devices")
    parser.add_argument("--approval-qr", action="store_true",
                        help="scan the linked device ID and the original device's setup and renewal approvals on Android")
    recovery.add_argument("--receive-groups", action="store_true",
                          help="receive five chats across a router interruption with the original desktop closed")
    recovery.add_argument("--linked-replies", action="store_true",
                          help="exchange replies with a linked Linux profile while the original is off")
    parser.add_argument("--mixed-activity", action="store_true",
                        help="check two chats offline after a text and a linked reply arrive in the same chat")
    parser.add_argument("--paused-renewals", nargs="?", const="private", choices=("private", "shared"),
                        help="renew two paused chats after Linux removal by private code (default) or shared history route")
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
                        help="with --history-inboxes, switch between inbox and history shortcuts without reopening. "
                             "Add --camera to select both chats from search using the original device's QR.")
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
                        help="with --phone-owner-inbox and --routed-approval, share a chat from Android and route "
                             "the initial request. Otherwise retry a renewal after restarting both devices")
    parser.add_argument("--routed-approval", action="store_true",
                        help="send approvals for setup and renewal with separate owner and contact confirmation")
    parser.add_argument("--miss-signals", action="store_true",
                        help="stop the phone through both one-minute windows and retry from the contact's review")
    parser.add_argument("--retry-from-result", action="store_true",
                        help="keep the acceptance screen open until setup and confirmation expire, then review each retry")
    parser.add_argument("--group-renewal", action="store_true",
                        help="renew two ready inboxes together with independent approvals after group setup")
    parser.add_argument("--search-setup", action="store_true",
                        help="use search for shared setup and renewal, or private setup and code recovery on an Android pair")
    parser.add_argument("--full-day", action="store_true",
                        help="use 24 hours plus 15 minutes for renewal or compare unequal day-long sharing windows")
    parser.add_argument("--background-inbox", action="store_true",
                        help="schedule sealed mail and temporarily disable Wi-Fi on a dedicated emulator")
    parser.add_argument("--background-second-only", action="store_true",
                        help="check two inboxes now but schedule sealed mail only for the second")
    parser.add_argument("--background-reviewed-reply", action="store_true",
                        help="queue and review the single-chat reply before requesting background checks")
    parser.add_argument("--detached-check", action="store_true",
                        help="detach while waiting for an alert using Android's am instrument --no-restart")
    parser.add_argument("--interrupt-background", action="store_true",
                        help="check late receipts in two chats, time out the active Android job and recover both")
    parser.add_argument("--charge-before-check", action="store_true",
                        help="hold two chats at 5 percent battery, restore power and return receipts separately")
    parser.add_argument("--expect-lost-response", action="store_true",
                        help="expect the disposable router to withhold the first background copy response")
    parser.add_argument("--repeat-check", action="store_true",
                        help="send again after the alert and wait for the next automatic check (up to 46 minutes)")
    parser.add_argument("--four-texts", action="store_true",
                        help="send four texts to one locked chat before the first automatic check")
    parser.add_argument("--host-forwarded-emulator", action="store_true",
                        help="use a private lab host's emulator ADB port for the background check")
    parser.add_argument("--lab-router", type=Path, help="pin file for a running disposable private router")
    parser.add_argument("--debug-key", type=Path, default=ROOT / "target/android-signing/debug.keystore")
    args = parser.parse_args()
    if args.recover_private_setup:
        if not args.lab_router or {name for name, value in vars(args).items() if value is True} != {"recover_private_setup"}:
            parser.error("--recover-private-setup requires --lab-router and runs its own private two-chat setup")
    if args.search_setup:
        shared = {"search_setup", "share_multiple", "routed_approval", "group_renewal"}
        private = {"search_setup", "android_pair", "camera", "private_group"}
        selected = {name for name, value in vars(args).items() if value is True}
        if args.lab_router or (selected != private and selected - {"full_day"} != shared):
            parser.error("--search-setup requires --android-pair --camera --private-group or "
                         "--share-multiple --routed-approval --group-renewal with optional --full-day")
    if args.linked_serial is not None:
        if not args.android_pair or args.background_inbox:
            parser.error("--linked-serial requires a foreground --android-pair test")
        if args.lab_router and not args.new_messages_only:
            parser.error("Separate Lab emulators require --new-messages-only")
        if not args.linked_serial.strip() or args.linked_serial == args.serial:
            parser.error("--linked-serial must identify a separate clean emulator")
    for scenario in ("interrupt_background", "expect_lost_response", "charge_before_check"):
        if not getattr(args, scenario):
            continue
        required = {"background_inbox", "detached_check", "share_multiple", scenario}
        if scenario == "charge_before_check":
            required.update({"full_day", "group_renewal", "routed_approval"})
            if args.host_forwarded_emulator:
                parser.error("--charge-before-check requires a local disposable emulator")
        if scenario == "expect_lost_response" and args.repeat_check:
            # Both grants must outlive the second scheduled job. A single
            # renewal leaves the other inbox on its 15-minute preview.
            required.update({"repeat_check", "full_day", "group_renewal", "routed_approval"})
        selected = {name for name, value in vars(args).items() if value is True}
        optional = set() if scenario == "charge_before_check" else {"host_forwarded_emulator"}
        if selected - optional != required:
            flags = " ".join("--" + name.replace("_", "-") for name in sorted(required))
            parser.error("Use only " + flags + (" and optionally --host-forwarded-emulator" if optional else ""))
    if args.choose_inboxes and not args.private_group:
        parser.error("--choose-inboxes requires --private-group")
    if args.private_group and (not args.android_pair or args.share_multiple):
        parser.error("--private-group requires --android-pair and replaces --share-multiple")
    if args.contact_list and (not args.new_messages_only or args.android_pair):
        parser.error("--contact-list requires --camera --new-messages-only with a Linux original")
    if args.new_messages_only and not args.android_pair:
        if (not args.camera or args.lab_router or any(enabled is True and name not in ("camera", "new_messages_only", "contact_list")
                                                     for name, enabled in vars(args).items())):
            parser.error("For a Linux original, use --new-messages-only with --camera and optional --contact-list on the standard test APK")
    if args.new_messages_only and args.choose_inboxes:
        parser.error("--new-messages-only excludes --choose-inboxes")
    if args.group_qr and not (args.private_group and args.new_messages_only):
        parser.error("--group-qr requires --private-group and --new-messages-only")
    if args.private_renewal and (not args.group_qr or args.background_inbox):
        parser.error("--private-renewal requires --group-qr without --background-inbox")
    if args.recover_renewals and not args.private_renewal:
        parser.error("--recover-renewals requires --private-renewal")
    if args.android_pair and args.background_inbox and not (
            args.new_messages_only and args.private_group and args.lab_router):
        parser.error("Pair background delivery requires two new IDs, --private-group and --lab-router")
    if args.android_pair and (not args.camera or any(
            enabled is True and name not in ("camera", "android_pair", "share_multiple", "private_group",
                                              "choose_inboxes", "new_messages_only", "group_qr", "private_renewal", "background_inbox",
                                              "host_forwarded_emulator", "search_setup", "recover_renewals")
            for name, enabled in vars(args).items())):
        parser.error("--android-pair requires --camera on a disposable emulator. Use --new-messages-only, "
                     "--share-multiple or both, or use --private-group with optional --choose-inboxes or --new-messages-only.")
    if args.notice_qr and (not args.camera or not args.share_multiple or any(
            enabled is True and name not in ("camera", "share_multiple", "notice_qr")
            for name, enabled in vars(args).items())):
        parser.error("--notice-qr requires --camera --share-multiple without other test modes")
    if args.approval_qr and (not args.phone_owner_inbox or not args.camera or args.routed_approval):
        parser.error("--approval-qr requires --phone-owner-inbox --camera without --routed-approval")
    if args.retry_from_result and (not args.phone_owner_inbox or args.miss_signals):
        parser.error("--retry-from-result needs --phone-owner-inbox without the cold restart in --miss-signals")
    if args.phone_owner_inbox and any(
            enabled is True and name not in ("phone_owner_inbox", "miss_signals", "routed_approval", "routed_request",
                                             "camera", "share_multiple", "approval_qr", "retry_from_result")
            for name, enabled in vars(args).items()):
        parser.error("--phone-owner-inbox supports --lab-router, --routed-approval, --routed-request, "
                     "--camera, --approval-qr, --share-multiple, --miss-signals and --retry-from-result")
    if args.phone_owner_inbox and args.share_multiple and not args.routed_request:
        parser.error("With --phone-owner-inbox, --share-multiple requires --routed-request")
    if args.phone_owner_inbox and args.routed_request and not args.routed_approval:
        parser.error("With --phone-owner-inbox, use --routed-request together with --routed-approval")
    if args.phone_owner and (not args.camera or args.lab_router or any(
            enabled is True and name not in ("camera", "phone_owner") for name, enabled in vars(args).items())):
        parser.error("--phone-owner requires --camera and runs without inbox or router options")
    if args.background_second_only and not (args.background_inbox and args.share_multiple):
        parser.error("--background-second-only requires --background-inbox and --share-multiple")
    if args.background_reviewed_reply and (not args.background_inbox or args.share_multiple or args.linked_replies):
        parser.error("--background-reviewed-reply requires the single-chat --background-inbox test")
    if args.mixed_activity and (not args.linked_replies or not args.full_day or args.background_inbox or args.lab_router):
        parser.error("--mixed-activity requires --linked-replies --full-day with the local ADB reverse router")
    if args.interrupt_waits and not args.mixed_activity:
        parser.error("--interrupt-waits requires --mixed-activity")
    if args.paused_renewals:
        selected = {name for name, value in vars(args).items() if value is True}
        if args.lab_router or selected != {"linked_replies", "full_day"}:
            parser.error("--paused-renewals requires only --linked-replies --full-day with the local ADB reverse router")
    if args.detached_check and not args.background_inbox:
        parser.error("--detached-check requires --background-inbox")
    if args.four_texts and (not args.detached_check or not args.full_day or args.repeat_check
                            or args.linked_replies or args.share_multiple):
        parser.error("--four-texts needs one inbox with --detached-check and --full-day, without --repeat-check")
    if args.repeat_check and not args.expect_lost_response and (not args.detached_check or not args.full_day
                              or args.linked_replies or args.share_multiple):
        parser.error("--repeat-check needs one inbox with --detached-check and --full-day")
    args.expire_reply = args.expire_reply or args.review_expiry
    if args.receive_groups and any((args.share_multiple, args.expire_reply, args.miss_signals,
                                    args.routed_approval, args.routed_request, args.routed_renewal,
                                    args.full_day, args.group_renewal, args.background_inbox, args.lab_router)):
        parser.error("--receive-groups uses five separate approvals and a disposable ADB reverse router")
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
    if args.miss_signals and not (args.phone_owner_inbox or (args.share_multiple and args.routed_approval)):
        parser.error("--miss-signals requires --phone-owner-inbox or --share-multiple with --routed-approval")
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
        # Choose the install and cleanup target locally, never from APK metadata.
        package = build.LAB_PACKAGE if args.lab_router else APP
        driver = build_driver(args.sdk, args.debug_key, temp, package)
        tools = args.sdk / "build-tools/35.0.1"
        manifest = subprocess.check_output([tools / "aapt2", "dump", "badging", args.apk])
        if not manifest.startswith(("package: name='" + package + "'").encode()):
            raise RuntimeError("Expected the matching Wobbegong Test or isolated Lab APK")

        def signer(path):
            info = subprocess.check_output([tools / "apksigner", "verify", "--print-certs", path])
            return re.findall(rb"certificate SHA-256 digest: ([a-f0-9]{64})", info)

        signatures = signer(driver)
        if len(signatures) != 1 or signer(args.apk) != signatures:
            raise RuntimeError("The app and test driver must have the same debug signer")
        with zipfile.ZipFile(args.apk) as archive:
            inventory = json.loads(archive.read(build.BUILD_INVENTORY))
        abis = inventory.get("abis")
        if (not isinstance(abis, list) or "x86_64" not in abis
                or inventory.get("package_name", APP) != package):
            raise RuntimeError("Expected a matching x86-64 emulator build")
        pin = build.lab_router(args.lab_router, abis, False)
        if inventory.get("lab_router_sha256") != build.lab_router_digest(pin):
            raise RuntimeError("The APK and fixture must use the same router configuration")
        phone = Phone(args.serial, stack, pin, camera=args.camera, background_inbox=args.background_inbox,
                      host_forwarded=args.host_forwarded_emulator, full_day=args.full_day,
                      detached_check=args.detached_check, repeat_check=args.repeat_check,
                      background_second_only=args.background_second_only,
                      background_reviewed_reply=args.background_reviewed_reply, four_texts=args.four_texts,
                      interrupt_background=args.interrupt_background, expect_lost_response=args.expect_lost_response,
                      charge_before_check=args.charge_before_check, search_setup=args.search_setup)
        linked_phone = None
        if args.linked_serial:
            linked_phone = Phone(args.linked_serial, stack, pin, camera=True)
            for device in (phone, linked_phone):
                device.check_emulator()
                if (device.adb("shell", "am", "get-current-user") != "0"
                        or device.adb("shell", "pm", "list", "users").count("UserInfo{") != 1):
                    raise RuntimeError("Use two disposable emulators with only the Owner user")
        phone.install(args.apk, driver)
        if linked_phone:
            # Each install checks for existing packages, including a second
            # ADB serial pointing at the same emulator. Each has its own cleanup.
            linked_phone.install(args.apk, driver)
        elif args.android_pair:
            phone.create_linked_user()
        case = RealBrowserGuiE2ETests("test_desktop_linked_inbox")
        case.setUp()
        stack.callback(case.tearDown)
        if args.phone_owner:
            phone.start(None)
            case.exercise_phone_owner(phone)
            phone.finish()
            print("Android owner approval recovery after restart, device list import and revocation passed")
            return
        case.exercise_linked_inbox(
            phone, phone_owner_inbox=args.phone_owner_inbox or args.android_pair, linked_phone=linked_phone,
            full_day=args.full_day,
            private_group=args.private_group, choose_inboxes=args.choose_inboxes,
            new_messages_only=args.new_messages_only or args.recover_private_setup,
            search_private=args.android_pair and args.search_setup, contact_list=args.contact_list or args.recover_private_setup,
            recover_private_setup=args.recover_private_setup,
            group_qr=args.group_qr, private_renewal=args.private_renewal, approval_qr=args.approval_qr,
            recover_renewals=args.recover_renewals,
            notice_qr=args.notice_qr,
            share_multiple=args.share_multiple or args.private_group or args.recover_history
            or args.recover_expired or paired or restore,
            receive_groups=args.receive_groups,
            restore_profile=args.restore_profile, history_inboxes=args.history_inboxes,
            switch_saved_routers=args.switch_saved_routers, interrupt_send=args.interrupt_send,
            recover_setup_pair=paired, renew_across_expiry=args.renew_across_expiry, restore_link=args.restore_link,
            linked_replies=args.linked_replies, mixed_activity=args.mixed_activity,
            paused_renewals=args.paused_renewals,
            interrupt_waits=args.interrupt_waits,
            recover_expired=args.recover_expired,
            recover_history=args.recover_history, recover_manual=args.recover_manual,
            expire_reply=args.expire_reply, review_expiry=args.review_expiry,
            miss_signals=args.miss_signals, retry_from_result=args.retry_from_result, group_renewal=args.group_renewal,
            routed_renewal=args.routed_renewal or args.routed_approval,
            routed_request=args.routed_request or (args.routed_approval and not args.phone_owner_inbox),
            routed_approval=args.routed_approval,
        )
        phone.finish()
    if args.android_pair:
        if args.search_setup:
            print("Android pair passed mixed private setup from search, code recovery, replies, catch-up and revocation")
        elif args.recover_renewals:
            print("Android pair passed renewal recovery after restart, separate approvals, delivery, replies, catch-up and revocation")
        elif args.private_renewal:
            print("Android pair passed private QR renewals, both confirmations, delivery, replies, catch-up and revocation")
        elif args.group_qr:
            print("Android pair passed chat selection, rescan after restart, mixed approval review, offline replies and revocation")
            if not args.background_inbox:
                print("Android pair passed approved chat search and private naming before the first text")
        elif args.new_messages_only and args.private_group:
            print("Android pair passed two new ID scans together, code recovery, separate approvals, offline replies and revocation")
            if args.background_inbox:
                print("Android pair passed setup scheduling, offline reading, relock and receipt return without TCP forwarding")
        elif args.private_group:
            print("Both private inboxes passed QR transfer, saved selection, code recovery, router reuse, offline replies and revocation")
            if args.choose_inboxes:
                print("The other three contacts had no active linked destinations")
        elif args.new_messages_only and args.share_multiple:
            print("Android pair passed adding a second chat without history, separate replies, catch-up and revocation")
        elif args.new_messages_only and args.lab_router:
            print("Android pair passed built-in router selection, setup wait, offline reply, restart and revocation without TCP forwarding")
        elif args.new_messages_only:
            print("Android pair passed separate contact and router scans, setup wait, offline reply, restart and revocation")
        else:
            print("Android pair passed contact-only transfer, private approval, offline reply, restart and revocation")
    elif args.recover_private_setup:
        print("Android private recovery passed two missed requests, separate approvals and isolated replies")
    elif args.contact_list:
        print("Linux and Android passed contact list entry, pending code recovery, offline replies and revocation")
    elif args.new_messages_only:
        print("Linux and Android passed approved chat search, private naming before first text, replies and revocation")
    elif args.phone_owner_inbox:
        print("Android owner approval, contact acceptance, delivery, renewal, catch-up, revocation and stop passed")
        if args.approval_qr:
            print("Android scanned the separate device ID and private approvals for setup and renewal with fresh consent")
        if args.routed_approval:
            print("Approvals reached Android and Linux without copying the fallback codes")
        if args.camera and not args.routed_request:
            print("Android scanned the encrypted inbox request without granting access to earlier texts")
        if args.routed_request:
            if args.camera:
                print("Android accepted the linked device’s history QR through the scanner")
            if args.share_multiple:
                print("Android stopped one chat’s history while its inbox and the other chat’s sync kept working")
            else:
                print("Android shared one chat, reviewed a routed request and stopped sync independently of delivery")
        if args.miss_signals:
            print("Android contact retried missed setup and confirmation after cold restart")
        if args.retry_from_result:
            print("Android contact reviewed both delivery windows and retried setup and confirmation from the acceptance result")
    elif args.notice_qr:
        print("Android scanned the renewal confirmation and stop notice, rejected the wrong chat and retained saved texts")
    elif args.receive_groups:
        print("Five Android inboxes, interrupted receive, restart and desktop catch-up passed")
    elif args.four_texts:
        print("Four locked texts opened once in order offline, after reconnect and on the desktop. Revocation passed.")
    elif args.charge_before_check:
        print("Delivery after charging, separate receipts, held draft, catch-up and revocation passed")
    elif args.interrupt_background:
        print("Grouped receipts, interrupted job, receive-only recovery, catch-up and revocation passed")
    elif args.expect_lost_response and args.repeat_check:
        print("Second scheduled delivery, isolated missed inbox, held draft, catch-up and revocation passed")
    elif args.expect_lost_response:
        print("One offline copy, missed inbox recovery, held draft, catch-up and revocation passed")
    elif args.background_reviewed_reply:
        print("Reviewed reply, scheduled delivery, offline reading, catch-up and revocation passed")
    elif args.background_second_only:
        print("Only the selected inbox had new mail offline. Both chats caught up once after reconnecting.")
    elif args.paused_renewals == "shared":
        print("Android routed two paused renewals after Linux removal and delivered both replies once")
    elif args.paused_renewals:
        print("Android renewed two paused inboxes after Linux removal and delivered both replies once")
    elif args.linked_replies:
        print("Linked replies on Android and Linux passed")
    elif args.restore_profile:
        print("Restored phone vault excluded after desktop restarts and locked again")
    elif args.restore_link:
        print("Restored revocation and fresh Android enrollment passed")
    elif args.search_setup:
        print("Android setup, waiting, renewal and confirmation from search passed")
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
