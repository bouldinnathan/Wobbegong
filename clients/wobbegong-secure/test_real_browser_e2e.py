#!/usr/bin/env python3
"""Real headless Chromium E2E suite for clients/wobbegong-secure + live 3-node wbgd cluster.

Spawns:
1. Blind onion relay (`wbgd --relay --listen-addr 127.0.0.1:0`) with zero-knowledge DHT & BlockStore.
2. Alice's turnkey UI gateway + `wbgd` endpoint (`launch.py --ui-port 0 --listen-addr 127.0.0.1:0`).
3. Bob's turnkey UI gateway + `wbgd` endpoint (`launch.py --ui-port 0 --listen-addr 127.0.0.1:0`).
4. Two isolated real headless Chromium contexts (`1440x900`) driving the full DOM UI end-to-end:
   - Pseudonymous WBG0 account onboarding and Blind Relay mesh connection in both UIs.
   - 1-shot X3DH invite creation/acceptance, live NDJSON contact sync, and 60-digit safety-code
     verification activating Verified Shields on both endpoints.
   - Live 1:1 Double Ratchet DM + multi-chunk (>64 KiB) encrypted PNG upload/decryption over the
     blind relay, inline `blob:` `<img>` rendering (`complete && naturalWidth > 0`), and monotonic
     receipt progression to `"4/4 Read"`.
   - Serverless Space + `#general` creation, Space invite & join, SenderKey channel messaging,
     Ed25519 emoji reactions, side-thread drawer replies, and encrypted Voice/Screen call frames.
   - Smoke check of untouched `clients/wobbegong-local` in headless Chromium.
   - Asserts 0 uncaught page errors, 0 console/CSP errors, and 0 HTTP >= 400 responses.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import quote
import zipfile
import zlib

REPO_ROOT = Path(__file__).resolve().parents[2]
SECURE_CLIENT_DIR = Path(__file__).resolve().parent
LOCAL_CLIENT_BIN = REPO_ROOT / "clients" / "wobbegong-local" / "wobbegong-local"
VIEWPORT = {"width": 1440, "height": 900}


def open_settings(page, section="account"):
    page.locator("#btn-footer-vault").click()
    page.locator(f'#modal-vault [data-section="{section}"]').click()


def open_inspector(page):
    page.locator("#chat-more").click()
    page.locator("#btn-toggle-inspector").click()


def message_action(page, label):
    """Open the options on the first message offering this exact action."""
    action = page.locator(".msg-action-btn, .reaction-chip", has_text=re.compile(f"^{re.escape(label)}$"))
    card = page.locator("#message-timeline .msg-card").filter(has=action).first
    more = card.get_by_role("button", name="Message options")
    if more.get_attribute("aria-expanded") != "true":
        more.click()
    card.locator(action).click()


def locate_wbg_binary(name: str) -> Path:
    """Locate `wbgd` or `wbg` in shared cargo `target/{release,debug}` or PATH."""
    for profile in ("debug", "release"):
        candidate = REPO_ROOT / "target" / profile / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which(name)
    if found:
        return Path(found).resolve()
    raise RuntimeError(f"Required binary {name!r} not found in target/{{debug,release}} or PATH")


def locate_chromium_executable() -> str | None:
    """Return system Chromium executable path when Playwright's bundled browser is absent."""
    env_override = os.environ.get("WBG_CHROMIUM_BIN", "").strip()
    if env_override and os.access(env_override, os.X_OK):
        return env_override
    for candidate in ("/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    for name in ("chromium", "chromium-browser", "google-chrome"):
        which_hit = shutil.which(name)
        if which_hit:
            return which_hit
    return None


def generate_multi_chunk_banner_png(path: Path, width: int = 420, height: int = 180) -> bytes:
    """Generate a crisp >64 KiB valid RGB PNG (exercising multi-chunk 64 KiB AEAD encryption)."""
    rows = bytearray()
    for y in range(height):
        rows.append(0)  # PNG filter type 0 (None)
        in_border = y < 4 or y >= height - 4
        for x in range(width):
            border_px = in_border or x < 4 or x >= width - 4
            if border_px:
                r, g, b = (16, 185, 129)  # Emerald border (#10b981)
            elif 22 <= x <= 96 and 28 <= y <= 152:
                # Stylized WBG0 emerald/cyan shield block on the left
                dx = abs(x - 59)
                dy = y - 28
                if dy < 75 and dx < 34 or (dy >= 75 and dx < max(4, 34 - (dy - 75) // 2)):
                    r = 16
                    g = min(235, 145 + (y // 3))
                    b = min(210, 115 + (x // 2))
                else:
                    r, g, b = (13, 23, 38)
            elif 124 <= x <= 388 and y in range(44, 62):
                # Primary accent bar
                r, g, b = (59, 130, 246)
            elif 124 <= x <= 340 and y in range(78, 92):
                # Secondary emerald bar
                r, g, b = (16, 185, 129)
            elif 124 <= x <= 296 and y in range(110, 124):
                # Tertiary indigo bar
                r, g, b = (99, 102, 241)
            elif (x % 24 == 0) or (y % 24 == 0):
                # Subtle slate coordinate grid
                r, g, b = (22, 35, 56)
            else:
                r = 11 + (y * 10) // height
                g = 18 + (x * 14) // width
                b = 31 + ((x + y) * 18) // (width + height)
            rows.extend((r, g, b))

    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type)
        crc = zlib.crc32(data, crc) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    # Level 0 store keeps raw crisp vector-sharp pixels while ensuring > 220 KiB (4 x 64 KiB chunks)
    idat = zlib.compress(bytes(rows), 0)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", idat)
        + png_chunk(b"IEND", b"")
    )
    path.write_bytes(png_bytes)
    return png_bytes


def png_dimensions(path: Path) -> tuple[int, int]:
    """Read `(width, height)` from a PNG file's IHDR header."""
    raw = path.read_bytes()
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n" or raw[12:16] != b"IHDR":
        raise ValueError(f"{path} is not a valid PNG")
    width, height = struct.unpack(">II", raw[16:24])
    return width, height


class ManagedProcess:
    """Subprocess wrapper capturing stdout lines in a background thread and cleaning up its process group."""

    def __init__(self, cmd: list[str], *, cwd: Path = REPO_ROOT) -> None:
        self.cmd = cmd
        self.lines: queue.Queue[str] = queue.Queue()
        self.collected_output: list[str] = []
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        self._reader = threading.Thread(target=self._pump_stdout, daemon=True)
        self._reader.start()

    def _pump_stdout(self) -> None:
        assert self.proc.stdout is not None
        try:
            for raw_line in self.proc.stdout:
                cleaned = raw_line.rstrip("\r\n")
                self.collected_output.append(cleaned)
                self.lines.put(cleaned)
        except ValueError:
            pass

    def wait_for_regex(self, pattern: str, timeout: float = 20.0) -> re.Match[str]:
        compiled = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                joined = "\n".join(self.collected_output)
                raise RuntimeError(
                    f"Process {self.cmd[0]} exited early ({self.proc.returncode}):\n{joined}"
                )
            remaining = max(0.05, min(0.25, deadline - time.monotonic()))
            try:
                line = self.lines.get(timeout=remaining)
            except queue.Empty:
                continue
            match = compiled.search(line)
            if match:
                return match
        joined = "\n".join(self.collected_output)
        raise TimeoutError(f"Timed out waiting for {pattern!r} from {self.cmd}:\n{joined}")

    def stop(self) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait(timeout=3.0)
        if self.proc.stdout is not None:
            self.proc.stdout.close()


class PageTelemetry:
    """Captures uncaught page errors, console/CSP errors, and HTTP >= 400 responses on a page."""

    def __init__(self, label: str, page: object) -> None:
        self.label = label
        self.page = page
        self.page_errors: list[str] = []
        self.console_errors: list[str] = []
        self.http_errors: list[str] = []
        self.closing = False

        page.add_init_script(
            "window.__wbgCspViolations = [];"
            "window.__wbgErrorToasts = [];"
            "document.addEventListener('securitypolicyviolation', (ev) => {"
            "  window.__wbgCspViolations.push(ev.violatedDirective + ':' + ev.blockedURI);"
            "});"
            "document.addEventListener('DOMContentLoaded', () => {"
            "  const tc = document.getElementById('toast-container');"
            "  if (tc && typeof MutationObserver !== 'undefined') {"
            "    new MutationObserver((mutations) => {"
            "      for (const m of mutations) {"
            "        for (const node of m.addedNodes) {"
            "          if (node && node.classList && node.classList.contains('toast-error')) {"
            "            window.__wbgErrorToasts.push(node.textContent || 'error toast');"
            "          }"
            "        }"
            "      }"
            "    }).observe(tc, { childList: true });"
            "  }"
            "});"
        )
        page.on("pageerror", self._on_page_error)
        page.on("console", self._on_console)
        page.on("response", self._on_response)

    def _on_page_error(self, exc: object) -> None:
        self.page_errors.append(f"[{self.label}] pageerror: {exc}")

    def _on_console(self, msg: object) -> None:
        msg_type = getattr(msg, "type", "")
        text = getattr(msg, "text", "")
        if self.closing and "AbortError" in text:
            return
        if msg_type == "error" or "content security policy" in text.lower():
            self.console_errors.append(f"[{self.label}] console.{msg_type}: {text}")

    def _on_response(self, resp: object) -> None:
        status = getattr(resp, "status", 200)
        url = getattr(resp, "url", "")
        if status >= 400:
            req = getattr(resp, "request", None)
            method = getattr(req, "method", "GET") if req else "GET"
            self.http_errors.append(f"[{self.label}] HTTP {status} on {method} {url}")

    def collect_csp_violations(self) -> list[str]:
        try:
            items = self.page.evaluate("() => window.__wbgCspViolations || []")
            return [f"[{self.label}] csp: {entry}" for entry in items]
        except Exception:
            return []

    def collect_error_toasts(self) -> list[str]:
        try:
            items = self.page.evaluate("() => window.__wbgErrorToasts || []")
            return [f"[{self.label}] toast-error: {entry}" for entry in items]
        except Exception:
            return []


class RealBrowserGuiE2ETests(unittest.TestCase):
    """Drives real headless Chromium against live `wbgd` BlindRelay + Alice + Bob + legacy local UI."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="wbg-real-browser-e2e-"))
        self.processes: list[ManagedProcess] = []
        env_shot_dir = os.environ.get("WBG_SCREENSHOT_DIR", "").strip()
        if env_shot_dir:
            self.screenshot_dir = Path(env_shot_dir).expanduser().resolve()
            self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        else:
            self.screenshot_dir = self.temp_dir / "screenshots"
            self.screenshot_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        for proc in reversed(self.processes):
            proc.stop()
        self.processes.clear()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _spawn(self, cmd: list[str]) -> ManagedProcess:
        mp = ManagedProcess(cmd)
        self.processes.append(mp)
        return mp

    def _wait_relay_listen_addr(self, wbg_bin: Path, relay_dir: Path, timeout: float = 15.0) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            res = subprocess.run(
                [str(wbg_bin), "--data-dir", str(relay_dir), "status"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                payload = json.loads(res.stdout)
                listen_addr = str(payload.get("listen_addr", ""))
                if listen_addr.startswith("127.0.0.1:") and not listen_addr.endswith(":0"):
                    return listen_addr
            time.sleep(0.1)
        raise TimeoutError("Relay wbgd did not report a bound 127.0.0.1:<port> listen_addr")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launcher")
    def test_pairing_theme_before_app_start(self) -> None:
        """Exercise the real desktop handoff and manual form before app.js can paint."""
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError as exc:
            self.skipTest(f"Python playwright package is unavailable: {exc}")

        # Catch the launch URL in our private test directory. The file itself
        # stays with the launcher and is redeemed once in the real browser.
        stub = self.temp_dir / "chromium"
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "${1#--app=}" > "$WBG_TEST_LAUNCH"\n')
        stub.chmod(0o700)
        with sync_playwright() as pw:
            engine = os.environ.get("WBG_PAIRING_BROWSER", "chromium")
            opts = {}
            if engine == "chromium" and (local := locate_chromium_executable()):
                opts["executable_path"] = local
            browser = getattr(pw, engine).launch(**opts)
            for mode, system_color, saved, saved_color in (
                ("dark", "rgb(8, 11, 16)", "daylight", "rgb(237, 243, 248)"),
                ("light", "rgb(237, 243, 248)", "midnight-oled", "rgb(0, 0, 0)"),
            ):
                profile = self.temp_dir / mode
                handoff = self.temp_dir / (mode + ".url")
                with patch.dict(os.environ, {
                    "PATH": str(self.temp_dir) + os.pathsep + os.environ["PATH"],
                    "DISPLAY": ":wbg-test", "WBG_TEST_LAUNCH": str(handoff),
                }):
                    launcher = self._spawn([
                        str(locate_wbg_binary("wobbegong")), "--data-dir", str(profile),
                        "--ui-port", "0", "--offline", "--keep-alive",
                    ])
                url = launcher.wait_for_regex(
                    r"Wobbegong E2EE ready at (http://127\.0\.0\.1:\d+/)"
                ).group(1)
                spanish = mode == "light"
                locale = "es-MX" if spanish else "en-US"
                lang = "es" if spanish else "en"
                label = "Código de acceso del navegador" if spanish else "Browser access code"
                submit = "Conectar navegador" if spanish else "Connect browser"
                page = browser.new_page(locale=locale, color_scheme=mode, viewport={"width": 375, "height": 650})
                page.set_default_timeout(5000)
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
                page.goto(url + "pair")
                expect(page.locator("html")).to_have_attribute("lang", lang)
                expect(page.locator("h1")).to_have_text("Conectar este navegador" if spanish else "Connect this browser")
                expect(page.locator("details")).to_contain_text("wbg --service-vault ui access-code")
                expect(page.locator("body")).to_have_css("background-color", system_color)
                self.assertTrue(page.evaluate("document.body.scrollWidth <= innerWidth"))
                if spanish:
                    # Only a supported built-in language can reach the unpaired page.
                    for preference, expected in (
                        ("es;q=0, fr", "en"), ("es;q=0.5, en;q=0.9", "en"),
                        ("en;q=0.3, ES-419;q=0.8", "es"), ("es;q=2, *", "en"),
                        ('es-"><pb-lang>', "en"),
                    ):
                        response = page.request.get(url, headers={"Accept-Language": preference})
                        self.assertEqual(response.status, 200)
                        self.assertIn(f'<html lang="{expected}">', response.text())
                        self.assertNotIn("pb-lang", response.text())
                # A rejected code must return focus and the error to the
                # keyboard user without returning the submitted secret.
                retry = browser.new_page(locale=locale, color_scheme=mode, viewport=page.viewport_size)
                retry.set_default_timeout(5000)
                retry.goto(url + "pair")
                field = retry.get_by_label(label)
                expect(field).to_have_attribute("aria-describedby", "pair-help")
                retry.keyboard.press("Tab")
                expect(field).to_be_focused()
                field.fill("0" * 64)
                with retry.expect_response(url + "pair") as rejected:
                    retry.keyboard.press("Enter")
                self.assertEqual(rejected.value.status, 403)
                expect(field).to_be_focused()
                expect(field).to_have_value("")
                expect(field).to_have_attribute("aria-invalid", "true")
                expect(field).to_have_attribute("aria-describedby", "pair-error pair-help")
                expect(retry.locator("html")).to_have_attribute("lang", lang)
                expect(retry.get_by_role("alert")).to_contain_text(
                    "no es válido o ha caducado" if spanish else "invalid or expired")
                expect(retry.locator("#pair-help")).to_contain_text("cinco minutos" if spanish else "five minutes")
                expect(retry.locator("body")).to_have_css("background-color", system_color)
                self.assertNotIn("0" * 64, retry.content())
                self.assertTrue(retry.evaluate("document.body.scrollWidth <= innerWidth"))
                retry.close()
                for automatic in (True, False):
                    # Hold the deferred bundle on the POST response and on the
                    # app shell. Neither may need it to set the initial colors.
                    paused = []
                    page.route("**/app.js", lambda route: paused.append(route))
                    expected = system_color if automatic else saved_color
                    if automatic:
                        page.goto(handoff.read_text().strip(), wait_until="commit")
                    else:
                        page.evaluate("v => localStorage.setItem('wbg_ui_pref_theme', v)", saved)
                        page.evaluate("localStorage.setItem('wbg_ui_pref_accent', 'iris')")
                        page.goto(url + "pair")
                        expect(page.locator("body")).to_have_css("background-color", expected)
                        button = page.get_by_role("button", name=submit)
                        accent = "rgb(96, 64, 173)" if saved == "daylight" else "rgb(182, 165, 255)"
                        expect(button).to_have_css("background-color", accent)
                        expect(page.locator(".pairing-brand")).to_have_css("color", accent)
                        code = subprocess.check_output([
                            str(locate_wbg_binary("wbg")), "--data-dir", str(profile),
                            "ui", "access-code",
                        ], text=True, timeout=10).strip()
                        page.get_by_label(label).fill(code)
                        button.click(no_wait_after=True)
                    for selector in ('meta[name="wbg-origin-proof"]', "#btn-cycle-theme"):
                        page.locator(selector).wait_for(state="attached")
                        if selector.startswith("meta"):
                            expect(page.locator("html")).to_have_attribute("lang", lang)
                            expect(page.locator("h1")).to_have_text(
                                "Abriendo Wobbegong" if spanish else "Opening Wobbegong")
                        expect(page.locator("body")).to_have_css("background-color", expected)
                        self.assertEqual(page.locator("html").get_attribute("data-accent"),
                                         None if automatic else "iris")
                        self.assertEqual(len(paused), 1)
                        paused.pop().continue_()
                    page.wait_for_load_state("load")
                    expect(page.locator("body")).to_have_css("background-color", expected)
                    self.assertEqual(page.evaluate("localStorage.getItem('wbg_ui_pref_theme')"),
                                     None if automatic else saved)
                    page.unroute("**/app.js")
                self.assertEqual(errors, [])
                page.close()
            browser.close()

    def _open_link_profile(self, browser, name, width):
        from playwright.sync_api import expect

        profile = self.temp_dir / name
        process = self._spawn([
            str(locate_wbg_binary("wobbegong")), "--data-dir", str(profile),
            "--ui-port", "0", "--offline", "--headless",
        ])
        process.wait_for_regex(r"Wobbegong E2EE ready at http://127\.0\.0\.1:\d+/")
        cli = [str(locate_wbg_binary("wbg")), "--data-dir", str(profile), "ui"]
        page = browser.new_page(viewport={"width": width, "height": 760})
        page.goto(subprocess.check_output([*cli, "url"], text=True, timeout=10).strip())
        code = subprocess.check_output([*cli, "access-code"], text=True, timeout=10).strip()
        page.get_by_label("Browser access code").fill(code)
        page.get_by_role("button", name="Connect browser").click()
        expect(page.locator("#link-new")).to_be_visible()
        return process, page

    def exercise_phone_owner(self, phone):
        """The original account and the only authority to approve or revoke live on Android."""
        from base64 import b64decode
        from playwright.sync_api import expect, sync_playwright

        def decode(image, prefix):
            scan = subprocess.run(["zbarimg", "--quiet", "--raw", "-"], timeout=10,
                                  input=b64decode(image, validate=True), capture_output=True)
            if scan.returncode or not scan.stdout.startswith(prefix) or len(scan.stdout.splitlines()) != 1:
                raise RuntimeError("Could not recover a single original-phone QR code")
            return scan.stdout.strip().decode("ascii")

        password = "disposable Linux fixture"
        opts = {"executable_path": path} if (path := locate_chromium_executable()) else {}
        with sync_playwright() as pw:
            browser = pw.chromium.launch(**opts)
            _, linked = self._open_link_profile(browser, "linked", 900)
            field = linked.locator

            def image(selector):
                expect(field(selector)).to_be_visible()
                return field(selector).evaluate("e => e.toDataURL().split(',')[1]")

            phone.step("ownercreate")
            field("#link-new > summary").click()
            field("#link-password").fill(password)
            field("#link-confirm").fill(password)
            field("#link-request").click()
            expect(field("#link-new-status")).to_contain_text("Request ready")
            key = field("#link-device-id").inner_text()
            phone.step("ownerrequest", qr=image("#link-new-qr"), expected=field("#link-request-code").input_value())
            field("#link-device-source > summary").click()
            phone.step("ownerdevice", qr=image("#link-device-source-qr"),
                       expected="WBG-LINK-DEVICE-1:" + key, key=key)
            phone.restart()
            expect(field("#link-device-groups")).to_have_text(" ".join(key[i:i + 8] for i in range(0, 64, 8)))
            phone.step("ownerfind", key=key)
            grant = phone.step("ownerrecover", qr=image("#link-device-source-qr"),
                               expected="WBG-LINK-DEVICE-1:" + key, key=key)
            field("#link-device-source > summary").click()
            field("#link-proof").fill(decode(grant["proof"], b"WBG-APPROVAL-2:"))
            account = decode(grant["account"], b"WBG-LINK-ACCOUNT-1:").removeprefix("WBG-LINK-ACCOUNT-1:")
            field("#link-original-id").fill(account)
            field("#link-finish-password").fill(password)
            field("#link-finish-copy").click()
            expect(field("#link-new-status")).to_contain_text("Account link confirmed")
            self.assertTrue(field("#link-account-id").inner_text().endswith(account))
            transfer = phone.step("ownerupdate", qr=image("#history-qr"), key=key,
                                  expected=field("#history-request-code").input_value())
            field("#history-sealed").fill(transfer["copy"])
            field("#history-target-pass").fill(password)
            field('button[value="history_import"]').click()
            expect(field("#history-roster")).not_to_be_empty()
            self.assertTrue(key in field("#history-roster").inner_text())
            self.assertFalse(field("#history-view").inner_text())
            self.assertFalse((self.temp_dir / "linked" / "vault.db").exists())
            notice = phone.step("ownerrevoke", key=key)
            field("#link-notice").fill(decode(notice["notice"], b"WBG-REVOKED-1:"))
            field("#link-apply-password").fill(password)
            field("#link-apply button").click()
            expect(field("#link-new-status")).to_contain_text("Account link revoked")
            expect(field("#history-target")).to_be_hidden()
            browser.close()

    def test_link_device_from_two_profiles(self) -> None:
        """A link needs both confirmations and must never open chat on the target."""
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError as exc:
            self.skipTest(f"Python playwright package is unavailable: {exc}")

        open_profile = self._open_link_profile

        def check_qr(page, side, expected):
            canvas = page.locator("#history-qr" if side == "history" else "#link-" + side + "-qr")
            expect(canvas).to_be_visible()
            if shutil.which("zbarimg"):
                scan = subprocess.run(["zbarimg", "--quiet", "--raw", "-"],
                                      input=canvas.screenshot(), capture_output=True, timeout=8)
                self.assertTrue(scan.returncode == 0 and scan.stdout.strip() == expected.encode())

        owner_pass = "disposable owner fixture"
        device_pass = "separate phone fixture"
        opts = {"executable_path": path} if (path := locate_chromium_executable()) else {}
        with sync_playwright() as pw:
            browser = pw.chromium.launch(**opts)
            _, owner = open_profile(browser, "original", 1200)
            owner.locator("#gate-create-alias").fill("pilot")
            owner.locator("#gate-create-passphrase").fill(owner_pass)
            owner.locator("#gate-create-button").click()
            expect(owner.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")
            expect(owner.locator("#link-new")).to_be_hidden()
            process, new = open_profile(browser, "phone", 375)
            new.locator("#link-new > summary").click()
            new.locator("#link-password").fill(device_pass)
            new.locator("#link-confirm").fill(device_pass)
            new.locator("#link-request").click()
            expect(new.locator("#link-new-status")).to_contain_text("Request ready")
            key = new.locator("#link-device-id").inner_text()
            request = new.locator("#link-request-code").input_value()
            check_qr(new, "new", request)
            new.locator("#link-device-source > summary").click()
            expect(new.locator("#link-new-qr")).to_be_hidden()
            grouped = " ".join(key[i:i + 8] for i in range(0, 64, 8))
            expect(new.locator("#link-device-groups")).to_have_text(grouped)
            device_code = "WBG-LINK-DEVICE-1:" + key
            check_qr(new, "device-source", device_code)
            self.assertTrue(new.locator("#link-new").evaluate("e => e.scrollWidth <= e.clientWidth"))
            open_settings(owner)
            owner.locator("#link-owner > summary").click()
            expect(owner.locator("#link-roster-label")).to_contain_text("0 of 16")
            owner.locator("#link-owner-request").fill(request)
            owner.locator("#link-owner-device").fill(device_code)
            expect(owner.locator("#link-owner-groups")).to_have_text(grouped)
            confirmation = owner.locator("#link-device-checked")
            self.assertFalse(owner.locator("#link-approve").evaluate("f => f.elements['link-device-checked'].checkValidity()"))
            confirmation.check()
            owner.locator("#link-owner-name").fill("Old request")
            owner.locator("#link-owner-request").fill(request + "x")
            expect(confirmation).not_to_be_checked()
            expect(owner.locator("#link-owner-name")).to_have_value("")
            owner.locator("#link-owner-request").fill(request)
            for device, password, result in [
                ("00" * 32, owner_pass, "Could not verify"),
                (grouped.upper(), device_pass, "Incorrect passphrase"),
                (device_code, owner_pass, "Approved."),
            ]:
                owner.locator("#link-owner-device").fill(device)
                if device == device_code:
                    owner.locator("#link-owner-name").fill("  Phone  ")
                    confirmation.check()
                owner.locator("#link-owner-password").fill(password)
                owner.locator("#link-approve button").click()
                expect(owner.locator("#link-owner-status")).to_contain_text(result)
                expect(confirmation).not_to_be_checked()
                self.assertFalse(owner.locator("#link-owner-password").input_value())
                if result != "Approved.":
                    expect(owner.locator("#link-owner-result")).to_be_hidden()
            expect(owner.locator("#link-roster li")).to_have_count(1)
            expect(owner.locator("#link-owner-name")).to_have_value("")
            expect(owner.locator("#link-roster bdi")).to_have_text("Phone")
            self.assertTrue(owner.locator("#link-roster li code").inner_text() == key)
            approval = owner.locator("#link-approval-code").input_value()
            account = owner.locator("#link-owner-account").inner_text()
            check_qr(owner, "owner", approval)
            account_toggle = owner.locator("#link-account-source > summary")
            account_toggle.click()
            expect(owner.locator("#link-owner-qr")).to_be_hidden()
            expect(owner.locator("#link-account-source-id")).to_have_text(account)
            check_qr(owner, "account-source", "WBG-LINK-ACCOUNT-1:" + account)
            account_toggle.click()
            expect(owner.locator("#link-owner-qr")).to_be_visible()
            new.locator("#link-proof").fill(approval)
            for identity, result in [("wrong", "Could not verify"), (account, "Account link confirmed")]:
                expect(new.locator("#history-request-result")).to_be_hidden()
                new.locator("#link-original-id").fill(identity)
                new.locator("#link-finish-password").fill(device_pass)
                new.locator("#link-finish-copy").click()
                expect(new.locator("#link-new-status")).to_contain_text(result)
            expect(new.locator("#link-device-source-qr")).to_have_attribute("width", "0")
            expect(new.locator("#link-device-groups")).to_be_empty()
            expect(new.locator("#history-target-pass")).to_have_value("")
            first_request = new.locator("#history-request-code").input_value()
            self.assertTrue(first_request.startswith("WBG-HISTORY-2:"))
            check_qr(new, "history", first_request)
            expect(owner.locator("#link-first-copy code")).to_have_text(key)
            owner.locator("#link-first-copy").get_by_role("button", name="Choose what to copy to this device").click()
            expect(owner.locator("#history-device")).to_have_value(key)
            expect(owner.locator("#history-contact")).to_have_value("")
            expect(owner.locator("#history-request")).to_have_value("")
            expect(owner.locator("#link-owner-result")).to_be_hidden()
            owner.locator("#link-roster button").click()
            expect(owner.locator("#link-revoke-id")).to_have_text(key)
            owner.locator("#link-name").fill("  Travel phone  ")
            for password, outcome in [(device_pass, "Incorrect passphrase"), (owner_pass, "Device name saved")]:
                owner.locator("#link-name-password").fill(password)
                owner.locator("#link-rename button").click()
                expect(owner.locator("#link-owner-status")).to_contain_text(outcome)
                expect(owner.locator("#link-name-password")).to_have_value("")
                expect(owner.locator("#link-revoke-password")).to_have_value("")
                if password == device_pass:
                    expect(owner.locator("#link-roster bdi")).to_have_text("Phone")
            expect(owner.locator("#link-roster bdi")).to_have_text("Travel phone")
            expect(owner.locator("#link-roster code")).to_have_text(key)
            owner.locator("#modal-vault [data-close-modal]").click()
            expect(owner.locator("#link-roster")).to_be_empty()
            expect(owner.locator("#link-account-source-id")).to_be_empty()
            expect(owner.locator("#link-account-source-qr")).to_have_attribute("width", "0")
            expect(owner.locator("#link-name")).to_have_value("")
            self.assertFalse(owner.locator("#link-approval-code").input_value())
            new.close()
            process.stop()
            _, reopened = open_profile(browser, "phone", 375)
            reopened.locator("#link-new > summary").click()
            reopened.locator("#link-password").fill(device_pass)
            reopened.locator("#link-resume").click()
            expect(reopened.locator("#link-new-status")).to_contain_text("Account link confirmed")
            self.assertTrue(reopened.locator("#link-account-id").inner_text().endswith(account))
            self.assertTrue(reopened.locator("#link-device-id").inner_text() == key)
            self.assertFalse((self.temp_dir / "phone" / "vault.db").exists())
            expect(reopened.locator("#gate-unlock-button")).to_be_disabled()
            history = reopened.locator("#history-target > summary")
            history.click()
            reopened.locator("#history-target-pass").fill(device_pass)
            reopened.locator('button[value="history_resume"]').click()
            expect(reopened.locator("#history-request-result")).to_be_visible()
            self.assertTrue(reopened.locator("#history-request-code").input_value() == first_request)
            expect(reopened.locator("#history-target-pass")).to_have_value("")
            reopened.locator("#history-target-pass").fill(device_pass)
            reopened.locator('button[value="history_request"]').click()
            expect(reopened.locator("#history-target-status")).to_contain_text("Send this request")
            expect(reopened.locator("#history-request-result")).to_be_visible()
            code = reopened.locator("#history-request-code")
            update_request = code.input_value()
            self.assertTrue(update_request.startswith("WBG-HISTORY-2:"))
            self.assertTrue(update_request != first_request)
            self.assertGreater(reopened.locator("#history-qr").evaluate("e => e.width"), 0)
            expect(reopened.locator("#history-target-pass")).to_have_value("")
            history.click()
            expect(code).to_have_value("")
            open_settings(owner)
            owner.locator("#link-owner > summary").click()
            owner.locator("#history-owner > summary").click()
            owner.locator("#history-approved > summary").click()
            expect(owner.locator("#history-approved-list bdi")).to_have_text("Travel phone")
            owner.locator("#history-approved-list button").click()
            expect(owner.locator("#history-device")).to_have_value(key)
            owner.locator("#history-contact").select_option("list-only")
            owner.locator("#history-request").fill(update_request)
            owner.locator("#history-owner-pass").fill(owner_pass)
            owner.locator('button[value="history_export"]').click()
            expect(owner.locator("#history-output")).to_be_visible()
            expect(owner.locator("#history-owner-pass")).to_have_value("")
            sealed = owner.locator("#history-copy").input_value()
            self.assertTrue(sealed.startswith("WBG-HISTORY-COPY-2:"))
            owner.locator("#history-owner > summary").click()
            expect(owner.locator("#history-copy")).to_have_value("")
            history.click()
            reopened.locator("#history-sealed").fill(sealed)
            reopened.locator("#history-target-pass").fill(device_pass)
            reopened.locator('button[value="history_import"]').click()
            expect(reopened.locator("#history-roster")).to_contain_text(key)
            expect(reopened.locator("#history-roster")).to_contain_text("This device")
            expect(reopened.locator("#history-roster")).not_to_contain_text("Travel phone")
            expect(reopened.locator("#history-view")).to_be_empty()
            expect(reopened.locator("#history-sealed")).to_have_value("")
            history.click()
            expect(reopened.locator("#history-roster")).to_be_empty()
            owner.locator("#link-roster button").click()
            self.assertTrue(owner.locator("#link-revoke-id").inner_text() == key)
            expect(owner.locator("#link-current-name")).to_have_text("Travel phone")
            expect(owner.locator("#link-name")).to_have_value("Travel phone")
            owner.locator("#link-revoke-cancel").click()
            expect(owner.locator("#link-name")).to_have_value("")
            expect(owner.locator("#link-revoke")).to_be_hidden()
            owner.locator("#link-roster button").click()
            owner.locator("#link-revoke-password").fill(device_pass)
            owner.locator("#link-revoke-submit").click()
            expect(owner.locator("#link-owner-status")).to_contain_text("Incorrect passphrase")
            expect(owner.locator("#link-roster li")).to_have_count(1)
            owner.locator("#link-revoke-password").fill(owner_pass)
            owner.locator("#link-revoke-submit").click()
            expect(owner.locator("#link-owner-status")).to_contain_text("Revoked on this account")
            expect(owner.locator("#link-roster li")).to_have_count(0)
            self.assertTrue(owner.locator("#link-revoked code").inner_text() == key)
            notice = owner.locator("#link-approval-code").input_value()
            check_qr(owner, "owner", notice)
            owner.locator("#link-revoked button").click()
            owner.locator("#link-revoke-password").fill(owner_pass)
            owner.locator("#link-revoke-submit").click()
            expect(owner.locator("#link-owner-result")).to_be_visible()
            self.assertTrue(owner.locator("#link-approval-code").input_value() == notice)
            reopened.locator("#link-notice").fill(notice)
            reopened.locator("#link-apply-password").fill(device_pass)
            reopened.locator("#link-apply button").click()
            expect(reopened.locator("#link-new-status")).to_contain_text("Account link revoked")
            expect(reopened.locator("#history-target")).to_be_hidden()
            expect(reopened.locator("#link-apply")).to_be_hidden()
            browser.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launcher")
    def test_desktop_linked_inbox(self) -> None:
        """A linked profile receives and replies after the original process exits."""
        self.exercise_linked_inbox()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launcher")
    def test_linked_inbox_routed_renewal(self) -> None:
        """Route initial setup and renewal with separate owner and contact consent."""
        self.exercise_linked_inbox(routed_renewal=True, routed_request=True, routed_approval=True)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launcher")
    def test_linked_inbox_contact_restart(self) -> None:
        """An offline contact can confirm a queued reply exactly once after restarting."""
        self.exercise_linked_inbox(restart_contact=True)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launcher")
    def test_check_multiple_linked_inboxes(self) -> None:
        """Two independently approved contacts can deliver while the original is off."""
        self.exercise_linked_inbox(multiple=True)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launcher")
    def test_share_selected_histories(self) -> None:
        """One transfer grants two read-only chats with independent withdrawal."""
        self.exercise_linked_inbox(share_multiple=True)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launcher")
    def test_choose_copied_inboxes(self) -> None:
        """Only the four chosen contacts can deliver to a newly linked device."""
        self.exercise_linked_inbox(private_group=True)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launcher")
    def test_recover_missed_device_revocation(self) -> None:
        """Only a signed withdrawal saved by a verified contact repairs a restored approval."""
        self.exercise_linked_inbox(recover=True)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launcher")
    def test_restored_contact_inbox(self) -> None:
        """A restored contact sends ordinary DMs without reviving a linked inbox."""
        self.exercise_linked_inbox(restore_contact=True)

    def exercise_linked_inbox(
        self, phone=None, restart_contact=False, multiple=False, recover=False, restore_contact=False,
        routed_renewal=False, routed_request=False, routed_approval=False, full_day=False,
        share_multiple=False, expire_reply=False, recover_history=False, recover_manual=False,
        miss_signals=False, group_renewal=False, recover_expired=False, review_expiry=False,
        linked_replies=False, mixed_activity=False, interrupt_waits=False, recover_setup_pair=False,
        restore_link=False, renew_across_expiry=False, restore_profile=False, history_inboxes=False,
        switch_saved_routers=False, interrupt_send=False, receive_groups=False, phone_owner_inbox=False,
        private_group=False, choose_inboxes=False, new_messages_only=False, group_qr=False, private_renewal=False,
        approval_qr=False, notice_qr=False, linked_phone=None, search_private=False, contact_list=False,
        recover_renewals=False, paused_renewals=None, retry_from_result=False, recover_private_setup=False,
    ) -> None:
        """Exercise the same desktop account and contacts with a linked app or emulator."""
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError as exc:
            self.skipTest(f"Python playwright package is unavailable: {exc}")

        def start_test_relay(address):
            process = self._spawn([str(locate_wbg_binary("wbgd")), "--data-dir", str(relay),
                                   "--relay", "--listen-addr", address])
            cli = locate_wbg_binary("wbg")
            self._wait_relay_listen_addr(cli, relay)
            status = json.loads(subprocess.check_output(
                [str(cli), "--data-dir", str(relay), "status"], text=True, timeout=10,
            ))
            return process, status["relay_peer_spec"]

        if phone and phone.lab_router:
            self.assertFalse(interrupt_waits or interrupt_send)
            spec = phone.lab_router
        else:
            relay = self.temp_dir / "relay"
            relay.mkdir()
            relay_process, spec = start_test_relay("127.0.0.1:0")

        def interrupt_phone_wait(step, contact):
            nonlocal relay_process
            # Dropping an ADB mapping alone leaves established sockets alive.
            # Stop only this test's router and retain its original pin.
            relay_process.stop()
            phone.step(step, peer=contact)
            relay_process, restored = start_test_relay(spec.split("#", 1)[0])
            self.assertTrue(restored == spec, "The disposable router changed after restart")
        stub = self.temp_dir / "chromium"
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "${1#--app=}" > "$WBG_TEST_LAUNCH"\n')
        stub.chmod(0o700)

        def launch(name):
            handoff = self.temp_dir / (name + ".url")
            handoff.unlink(missing_ok=True)
            with patch.dict(os.environ, {
                "PATH": str(self.temp_dir) + os.pathsep + os.environ["PATH"],
                "DISPLAY": ":wbg-test", "WBG_TEST_LAUNCH": str(handoff),
            }):
                process = self._spawn([
                    str(locate_wbg_binary("wobbegong")), "--data-dir", str(self.temp_dir / name),
                    "--ui-port", "0", "--no-relay-discovery", "--relay", spec, "--keep-alive",
                ])
            process.wait_for_regex(r"Wobbegong E2EE ready at http://127\.0\.0\.1:\d+/")
            deadline = time.monotonic() + 5
            while not handoff.exists() or not handoff.stat().st_size:
                if time.monotonic() > deadline:
                    self.fail("Missing private desktop launch file")
                time.sleep(0.05)
            page = browser.new_page(viewport=VIEWPORT)
            page.set_default_timeout(12000)
            page.goto(handoff.read_text().strip(), wait_until="commit")
            return process, page

        def api(page, endpoint, data=None):
            headers = {
                "X-Wbg-Ui-Request": "1",
                "X-Wbg-Ui-Session": page.evaluate("sessionStorage.getItem('wbg-paired-origin')"),
            }
            response = page.request.fetch(
                page.url + "api/v1/" + endpoint, method="GET" if data is None else "POST",
                headers=headers, data=data,
            )
            self.assertEqual(response.status, 200, endpoint)
            return response.json()

        def create(page, alias, password):
            page.locator("#gate-create-alias").fill(alias)
            page.locator("#gate-create-passphrase").fill(password)
            page.locator("#gate-create-button").click()
            expect(page.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")
            return api(page, "status")["account"]["account_id"]

        def send(page, message):
            page.locator("#compose-input").fill(message)
            page.locator("#btn-send-message").click()
            expect(page.locator("#message-timeline")).to_contain_text(message)

        def open_links(page):
            open_settings(page)
            if not page.locator("#link-owner[open]").count():
                page.locator("#link-owner > summary").click()

        def handoff(page):
            expect(page.locator("#device-text-output")).to_be_visible()
            return page.locator("#device-text-code").input_value()

        def transfer_images(panel, count, single_hint):
            panel.locator("summary").click()
            canvas = panel.locator("canvas")
            frames = []
            for index in range(count):
                if index:
                    panel.get_by_role("button", name="Next part").click()
                expect(panel.locator("p")).to_contain_text(
                    f"Part {index + 1} of {count}" if count > 1 else single_hint)
                frames.append(canvas.evaluate("e => e.toDataURL().split(',')[1]"))
            self.assertEqual(len(set(frames)), count)
            return frames

        def notice_images(page, sealed, hint):
            self.assertTrue(sealed.startswith("WBG-DEVICE-TEXT-1:"))
            parts = {1366: 1, 5462: 4}.get(len(sealed.removeprefix("WBG-DEVICE-TEXT-1:")))
            self.assertIsNotNone(parts)
            return transfer_images(page.locator("#device-text-qrs"), parts, hint)

        def reopen_original():
            process, page = launch("original")
            page.locator("#gate-unlock-passphrase").fill(owner_pass)
            page.locator("#gate-unlock-button").click()
            page.locator("#contacts-list").get_by_text("diver", exact=True).click()
            return process, page

        def reopen_recipient(profile):
            process, page = launch(profile)
            page.locator("#gate-unlock-passphrase").fill(peer_pass)
            page.locator("#gate-unlock-button").click()
            page.locator("#contacts-list").get_by_text("pilot", exact=True).click()
            deadline = time.monotonic() + 15
            while spec not in api(page, "status")["relay_connections"].get("restore_targets", []):
                if time.monotonic() > deadline:
                    self.fail("The contact did not reconnect to the pinned router")
                time.sleep(0.2)
            return process, page

        def reopen_contact():
            nonlocal contact_process
            contact_process, page = reopen_recipient("contact")
            return page

        keep_sharing = bool(group_renewal and phone and phone.camera and not phone.lab_router)
        initial_duration = "preview_with_replies" if keep_sharing else "preview"
        renewal_duration = "day_with_setup" if full_day else "one_day"
        if keep_sharing:
            renewal_duration = "day_with_setup_and_replies" if full_day else "one_day_with_replies"
        group_setup = bool(phone and share_multiple and routed_approval)
        keep_reply = group_setup and not group_renewal
        mismatch = "one_day" if full_day else None  # Otherwise leave the 15-minute default.

        def start_setup_wait(contact):
            linked.locator("#device-text-reply-here").get_by_role(
                "button", name="Wait for setup · 1 inbox", exact=True,
            ).click()
            expect(linked.locator("#device-text-action")).to_have_value("receive_inbox")
            expect(linked.locator("#device-text-contact")).to_have_value(contact)
            expect(linked.locator("#device-text-router")).to_have_value(spec)
            expect(linked.locator("#device-text-output")).to_be_hidden()
            expect(linked.locator("#device-text-wait-for-setup")).to_be_checked()
            expect(linked.locator("#device-text-single-display")).to_have_value("summary")
            expect(linked.locator("#device-text-pass")).to_have_value("")
            expect(linked.locator("#device-text-consent")).not_to_be_checked()
            linked.locator("#device-text-pass").fill(linked_pass)
            linked.locator("#device-text-consent").check()
            with linked.expect_request(lambda r: r.url.endswith("/api/v1/desktop/device-inbox")) as waiting:
                linked.locator("#device-text-submit").click()
            request = waiting.value.post_data_json
            self.assertTrue(request["action"] == "receive_inbox" and request["wait_for_setup"]
                            and request["summary_only"] and not request.get("history_consent"))

        def submit(page, action, password, contact, code=None, *, duration=None, sync=False, additional=None,
                   device=None):
            page.locator("#device-text-action").select_option(action)
            if page is linked:
                page.locator("#device-text-contact").fill(contact)
            else:
                page.locator("#device-text-select").select_option(contact)
                page.locator("#device-text-key").fill(device or key)
            if action not in ("stop_history", "disconnect_history"):
                page.locator("#device-text-router").fill(spec)
            if sync:
                page.locator("#device-text-sync").check()
            if restart_contact and action in ("request_inbox", "approve_inbox", "accept_inbox"):
                duration = duration or "one_day"
            if duration:
                choice = page.locator("#device-text-duration")
                if choice.is_disabled():
                    self.assertIn(action, ("send_renewal_inbox", "renew_inbox"))
                    expect(choice).to_have_value(duration)
                    expect(page.locator("#device-text-help")).to_contain_text("Pending renewal")
                else:
                    choice.select_option(duration)
                if duration.endswith("_replies"):
                    expect(page.locator("#device-text-consent-label")).to_contain_text("copy new replies between")
                if not duration.startswith("preview"):
                    lifetime = "24 hours and 15 minutes" if duration.startswith("day_with_setup") else "24 hours"
                    if duration.endswith("_replies"):
                        lifetime += " with linked reply sharing"
                    expect(page.locator("#device-text-consent-label")).to_contain_text(lifetime + " from")
            if code:
                page.locator("#device-text-input").fill(code)
            if additional:
                extra = page.locator("#device-text-choices input").all()
                for selected in additional if isinstance(additional, tuple) else (additional,):
                    choice, = [box for box in extra if box.input_value() == selected]
                    choice.check()
            page.locator("#device-text-pass").fill(password)
            page.locator("#device-text-consent").check()
            page.locator("#device-text-submit").click()
            self.assertFalse(page.locator("#device-text-pass").input_value())

        def request_linux_link(page):
            page.locator("#link-new > summary").click()
            page.locator("#link-password").fill(linked_pass)
            page.locator("#link-confirm").fill(linked_pass)
            page.locator("#link-request").click()
            expect(page.locator("#link-new-status")).to_contain_text("Request ready")
            return page.locator("#link-device-id").inner_text(), page.locator("#link-request-code").input_value()

        def exchange_linked_replies():
            # Both grants need the roster issued after the last enrollment.
            phone.background()
            phone_window = "day_with_setup_and_replies" if full_day else "preview_with_replies"
            linux_window = "one_day_with_replies" if full_day else "preview_with_replies"
            if mixed_activity or paused_renewals:
                # Prepare the sharing request last so its review button still
                # targets the first chat when the original goes offline.
                extra_window = phone_window if paused_renewals else "preview"
                extra = phone.step("resume", key=key, account=owner_id, peer=other_id,
                                   sharing=phone_window if paused_renewals else None)["code"]
                phone_code = phone.step("second", peer=peer_id, sharing=phone_window)["code"]
            else:
                phone_code = phone.step("resume", key=key, account=owner_id, peer=peer_id, sharing=phone_window)["code"]
            owner.locator("#history-owner > summary").click()
            owner.locator("#history-contact").select_option(peer_id)
            owner.locator("#history-device").fill(linux_key)
            owner.locator("#history-request").fill(linked.locator("#history-request-code").input_value())
            owner.locator("#history-owner-pass").fill(owner_pass)
            owner.locator('button[value="history_export"]').click()
            expect(owner.locator("#history-output")).to_be_visible()
            linked.locator("#history-sealed").fill(owner.locator("#history-copy").input_value())
            linked.locator("#history-target-pass").fill(linked_pass)
            linked.locator('button[value="history_import"]').click()
            expect(linked.locator("#history-roster")).to_contain_text(key)
            owner.locator("#history-owner > summary").click()
            linked.locator("#history-target > summary").click()
            linked.locator("#device-text-title").click()
            submit(linked, "request_inbox", linked_pass, peer_id, duration=linux_window)
            owner.locator("#device-text-title").click()
            if mixed_activity or paused_renewals:
                submit(owner, "approve_inbox", owner_pass, other_id, extra, duration=extra_window)
                open_links(second)
                second.locator("#device-text-title").click()
                submit(second, "accept_inbox", peer_pass, owner_id, handoff(owner), duration=extra_window)
                expect(second.locator("#device-text-status")).to_contain_text("Inbox accepted")
                second.locator("#modal-vault [data-close-modal]").click()
            open_links(peer)
            peer.locator("#device-text-title").click()
            for device, request, duration in [(linux_key, handoff(linked), linux_window), (key, phone_code, phone_window)]:
                submit(owner, "approve_inbox", owner_pass, peer_id, request, duration=duration, device=device)
                submit(peer, "accept_inbox", peer_pass, owner_id, handoff(owner), duration=duration, device=device)
                expect(peer.locator("#device-text-status")).to_contain_text("Inbox accepted")
            if full_day:
                # The contact has both accepted grants. Linux ends first,
                # so both rows must report its deadline for sharing.
                peer.locator("#device-text-action").select_option("review_destinations_inbox")
                peer.locator("#device-text-select").select_option(owner_id)
                peer.locator("#device-text-pass").fill(peer_pass)
                peer.locator("#device-text-consent").check()
                peer.locator("#device-text-submit").click()
                rows = peer.locator("#device-text-messages article")
                expect(rows).to_have_count(2)
                self.assertTrue(rows.locator("code").all_text_contents() == [linux_key, key])
                earlier = rows.first.locator("p").first.inner_text().removeprefix("Access ends ")
                self.assertTrue(earlier and earlier not in rows.last.locator("p").first.inner_text())
                for row in rows.all():
                    expect(row).to_contain_text("Approvals match until " + earlier)
            peer.locator("#modal-vault [data-close-modal]").click()
            owner.close()
            original.stop()
            phone.step("sibling_send", peer=peer_id, waitAfterReply=phone.detached_check or interrupt_waits)
            if paused_renewals:
                # Collect the second setup within its first minute, before
                # the cold restart and the other device's round trip.
                phone.step("second_sharing", peer=other_id)
            if interrupt_waits:
                expect(peer.locator("#message-timeline").get_by_text("Written on Android", exact=True)).to_have_count(1)
                # Allow the receipt to get back, then require the phone to
                # prove delivery and offer only a new receive for the wait.
                time.sleep(2)
                interrupt_phone_wait("delivery_interrupted", peer_id)
                phone.step("retry_listen", peer=peer_id)
            if phone.detached_check:
                time.sleep(9)
                send(peer, "Answer after delivery")
                phone.step("sibling_answer")
            if not phone.background_inbox:
                stopped = phone.stop_for_restart()
            submit(linked, "receive_inbox", linked_pass, peer_id)
            status = linked.locator("#device-text-status")
            expect(status).to_contain_text("Saved one reply from another linked device", timeout=15000)
            expect(linked.locator("#device-text-messages article.outgoing p")).to_have_text(["Written on Android"])
            origins = linked.locator("#device-text-messages article.outgoing small")
            expect(origins).to_have_text(["You · Another linked device"])
            if phone.background_inbox:
                # Schedule just before the send to keep the first job's
                # window independent of the Linux setup and checks.
                phone.step("schedule", peer=peer_id, sibling=True)
            submit(linked, "reply_inbox", linked_pass, peer_id, "Written on Linux")
            expect(status).to_contain_text("Reply delivered", timeout=15000)
            expect(origins).to_have_text(["You · Another linked device", "You"])
            if not mixed_activity:
                linked.close()
                linked_process.stop()
            if phone.background_inbox:
                phone.reopen_sealed_copy(key, owner_id, peer_id, sibling=True)
                # The phone started a receive-only wait on the remembered
                # route. Send after a normal seven-second check would end.
                time.sleep(9)
                send(peer, "After the short check")
                phone.step("late_contact_text")
                phone.restart()
            else:
                if mixed_activity:
                    send(peer, "After the Linux reply")
                    if not interrupt_waits:
                        send(second, "Separate unread chat")
                phone.resume_after_stop(stopped)
                if mixed_activity:
                    pair = dict(key=key, account=owner_id, peer=peer_id, other=other_id)
                    # Restore the same route only after the failed group
                    # has started its explicitly authorized receive wait.
                    phone.step_without_router("mixed_wait", **pair)
                    if interrupt_waits:
                        # Let the first inbox finish its quiet interval while
                        # the second still has no activity in its 30s wait.
                        time.sleep(15)
                        interrupt_phone_wait("one_interrupted", other_id)
                        send(second, "Separate unread chat")
                        phone.step("retry_listen", peer=other_id, incoming=True)
                    phone.step("mixed_collect", recovered=interrupt_waits, **pair)
                    phone.restart()
                    phone.step_without_router("mixed_read", **pair)
                    phone.restart()
                    submit(linked, "reply_inbox", linked_pass, peer_id, "Second Linux reply")
                    expect(status).to_contain_text("Reply delivered", timeout=15000)
                    expect(linked.locator("#device-text-messages article.outgoing p")).to_have_text(
                        ["Written on Android", "Written on Linux", "Second Linux reply"])
                    phone.step("mixed_reply", **pair)
                    send(peer, "Open this chat only")
                    phone.step("mixed_chosen", **pair)
                    submit(linked, "reply_inbox", linked_pass, peer_id, "Linux while drafting")
                    expect(status).to_contain_text("Reply delivered", timeout=15000)
                    linked.close()
                    linked_process.stop()
                    phone.step("draft_summary", **pair)
                    phone.restart()
                    phone.step_without_router("draft_activity", **pair)
                    phone.restart()
                    phone.step_without_router("draft_recent", **pair)
                    send(peer, "While Android writes")
                    phone.step("draft_receive", **pair)
                    phone.restart()
            paused_queue = full_day and not (mixed_activity or paused_renewals or phone.background_inbox or phone.lab_router)
            phone.step("siblings_received" if full_day else "siblings_done", key=key, account=owner_id,
                       remember=paused_queue,
                       peer=peer_id, copied=phone.background_inbox, mixed=mixed_activity,
                       other=other_id if mixed_activity else None)
            _, reopened = reopen_original()
            expected = ["Written on Android", "Written on Linux"]
            if mixed_activity:
                expected.extend(["After the Linux reply", "Second Linux reply", "Open this chat only",
                                 "Linux while drafting", "While Android writes"])
                expect(reopened.locator("#message-timeline")).not_to_contain_text("Separate unread chat")
            if phone.detached_check:
                expected.append("Answer after delivery")
            if phone.background_inbox:
                expected.append("After the short check")
            for page in (reopened, peer):
                for body in expected:
                    expect(page.locator("#message-timeline").get_by_text(body, exact=True)).to_have_count(
                        1, timeout=20000)
                if mixed_activity:
                    expect(page.locator("#message-timeline")).not_to_contain_text("Phone editor only")
            if full_day:
                renew_after_removal(reopened, paused_queue)

        def renew_after_removal(reopened, paused_queue):
            nonlocal peer
            if paused_queue:
                # Let only the first sealed reply reach the mailbox. The
                # contact must not acknowledge it until the phone has
                # imported the updated device list and restarted offline.
                peer.close()
                contact_process.stop()
                phone.step("before_removal", peer=peer_id)
            open_links(reopened)
            reopened.locator("#link-roster li").filter(has_text=linux_key).locator("button").click()
            expect(reopened.locator("#link-revoke-id")).to_have_text(linux_key)
            reopened.locator("#link-revoke-password").fill(owner_pass)
            reopened.locator("#link-revoke-submit").click()
            expect(reopened.locator("#link-owner-status")).to_contain_text("Revoked on this account")
            request = phone.step("late_request")["code"]
            # Only update membership. Replacing texts from the original
            # would mask a lost or duplicate local reply after renewal.
            reopened.locator("#link-roster li").filter(has_text=key).locator("button").click()
            expect(reopened.locator("#link-revoke-id")).to_have_text(key)
            reopened.locator("#link-inbox-approvals").click()
            expect(reopened.locator("#device-text-action")).to_have_value("review_approvals_inbox")
            reopened.locator("#device-text-pass").fill(owner_pass)
            reopened.locator("#device-text-consent").check()
            reopened.locator("#device-text-submit").click()
            approval = reopened.locator("#device-text-messages")
            expect(approval).to_contain_text("Earlier device list")
            approval.get_by_role("button", name="Prepare device list update").click()
            expect(reopened.locator("#history-contact")).to_have_value("list-only")
            expect(reopened.locator("#history-device")).to_have_value(key)
            expect(reopened.locator("#history-request")).to_have_value("")
            expect(reopened.locator("#history-owner-pass")).to_have_value("")
            reopened.locator("#history-request").fill(request)
            reopened.locator("#history-owner-pass").fill(owner_pass)
            reopened.locator('button[value="history_export"]').click()
            expect(reopened.locator("#history-output")).to_be_visible()
            expect(reopened.locator("#history-owner-status")).to_contain_text("No contacts or messages included")
            phone.step("sharing_paused", copy=reopened.locator("#history-copy").input_value(),
                       key=key, removed=linux_key, peer=peer_id, held=paused_queue,
                       other=other_id if mixed_activity or paused_renewals else None, pausedRenewals=bool(paused_renewals))
            if paused_renewals:
                routed = paused_renewals == "shared"
                requests = phone.step("pairrenew", peer=peer_id, other=other_id, pausedRenewals=True,
                                      routed=routed, key=key, removed=linux_key)
                reopened.locator("#history-owner > summary").click()
                reopened.locator("#device-text-title").click()
                for contact, page, field, body in (
                    (peer_id, peer, "code", "First chat renewed"),
                    (other_id, second, "nextCode", "Second chat renewed"),
                ):
                    if routed:
                        self.assertNotIn(field, requests)
                        submit(reopened, "approve_renewal_inbox", owner_pass, contact, duration="one_day_with_replies")
                    else:
                        submit(reopened, "approve_inbox", owner_pass, contact, requests[field],
                               duration="one_day_with_replies")
                    open_links(page)
                    if not page.locator("#device-text[open]").count():
                        page.locator("#device-text-title").click()
                    submit(page, "replace_inbox", peer_pass, owner_id, handoff(reopened), duration="one_day_with_replies")
                    # sharing_renewed closes the Android instrumentation session.
                    phone.step("first_renewed" if contact == peer_id else "sharing_renewed",
                               peer=contact, copy=handoff(page), renewedBody=body)
                    page.locator("#modal-vault [data-close-modal]").click()
                    expect(page.locator("#message-timeline").get_by_text(body, exact=True)).to_have_count(1, timeout=20000)
                reopened.locator("#modal-vault [data-close-modal]").click()
                for contact, body, unrelated in ((peer_id, "First chat renewed", "Second chat renewed"),
                                                 (other_id, "Second chat renewed", "First chat renewed")):
                    for _ in range(100):
                        texts = [row["body"] for row in api(reopened, f"dms/{contact}/messages")["messages"]]
                        if body in texts:
                            break
                        time.sleep(0.2)
                    self.assertEqual(texts.count(body), 1)
                    self.assertEqual(texts.count(unrelated), 0)
                return
            if paused_queue:
                pair = dict(key=key, account=owner_id, peer=peer_id)
                phone.restart()
                phone.step_without_router("paused_receipt", **pair)
                peer = reopen_contact()
                expect(peer.locator("#message-timeline").get_by_text(
                    "Before removal", exact=True)).to_have_count(1, timeout=20000)
                phone.step("collect_paused", **pair)
                phone.restart()
                renewal = phone.step("renew_paused", duration="one_day", **pair)["code"]
                for page, contact in ((peer, owner_id), (reopened, peer_id)):
                    rows = api(page, f"dms/{contact}/messages")["messages"]
                    self.assertFalse(any(row["body"] == "Held during removal" for row in rows))
            else:
                renewal = phone.step("renew", peer=peer_id, duration="one_day")["code"]
            reopened.locator("#history-owner > summary").click()
            reopened.locator("#device-text-title").click()
            submit(reopened, "approve_inbox", owner_pass, peer_id, renewal, duration="one_day")
            open_links(peer)
            if not peer.locator("#device-text[open]").count():
                peer.locator("#device-text-title").click()
            submit(peer, "replace_inbox", peer_pass, owner_id, handoff(reopened), duration="one_day")
            phone.step("sharing_renewed", peer=peer_id, copy=handoff(peer), held=paused_queue)
            for page in (reopened, peer):
                page.locator("#modal-vault [data-close-modal]").click()
                expect(page.locator("#message-timeline").get_by_text("After renewal", exact=True)).to_have_count(
                    1, timeout=20000)
                if paused_queue:
                    texts = page.locator("#message-timeline .msg-body").all_text_contents()
                    expected = ["Written on Android", "Written on Linux", "Before removal",
                                "Held during removal", "After renewal"]
                    self.assertTrue([text for text in texts if text in expected] == expected,
                                    "Expected one copy of each linked reply in order across renewal")

        def read_saved(contact):
            linked.locator("#history-target > summary").click()
            linked.locator("#history-saved").select_option(contact)
            linked.locator("#history-target-pass").fill(linked_pass)
            linked.locator('button[value="history_show"]').click()
            expect(linked.locator("#history-view code")).to_have_text(contact)
            return linked.locator("#history-inbox")

        def choose_from_chat(label, action, contact):
            linked.locator("#history-inbox").get_by_role("button", name=label, exact=True).click()
            expect(linked.locator("#history-view")).to_be_empty()
            expect(linked.locator("#history-inbox")).to_be_empty()
            expect(linked.locator("#device-text-action")).to_have_value(action)
            expect(linked.locator("#device-text-contact")).to_have_value(contact)
            for field in ("router", "pass", "input"):
                expect(linked.locator("#device-text-" + field)).to_have_value("")
            expect(linked.locator("#device-text-consent")).not_to_be_checked()
            expect(linked.locator("#device-text-choices input:checked")).to_have_count(0)

        def verified_peer(profile, alias):
            contact_process, peer = launch(profile)
            peer_id = create(peer, alias, peer_pass)
            invite = api(owner, "invites/create", {})["invite_code"]
            api(peer, "invites/accept", {"invite_code": invite, "alias": "pilot"})
            peer.locator("#contacts-list").get_by_text("pilot", exact=True).click()
            send(peer, "Before linking")
            owner.locator("#contacts-list").get_by_text(alias, exact=True).click()
            expect(owner.locator("#message-timeline")).to_contain_text("Before linking", timeout=15000)
            for page in (owner, peer):
                page.locator("#btn-verify-contact").click()
                expect(page.locator("#modal-verify")).to_be_visible()
            safety = owner.locator("#verify-local-code").input_value()
            self.assertTrue(safety and safety == peer.locator("#verify-local-code").input_value())
            for page in (owner, peer):
                page.locator("#verify-safety-input").fill(safety)
                page.locator('#verify-contact-form button[type="submit"]').click()
                expect(page.locator("#btn-verify-contact")).to_have_text("✓ Verified")
            return contact_process, peer, peer_id

        def review_received(page, password, contact, action, duration=None, other=None, missed=False):
            # The group renewal run starts from the owner's device list,
            # without specifying either contact or copying a private code.
            by_device = group_renewal and other is not None
            if by_device:
                page.locator("#device-text-action").select_option("review_device_inbox")
                expect(page.locator("#device-text-select")).to_be_hidden()
                expect(page.locator("#device-text-contact")).to_be_hidden()
                page.locator("#device-text-approved > summary").click()
                devices = page.locator("#device-text-approved-list article")
                expect(devices).to_have_count(1)
                self.assertTrue(devices.locator("code").inner_text() == key)
                devices.get_by_role("button", name="Use this device").click()
                self.assertTrue(page.locator("#device-text-key").input_value() == key)
            else:
                page.locator("#device-text-action").select_option("review_inbox")
                page.locator("#device-text-select").select_option(contact)
                expect(page.locator("#device-text-key")).to_be_hidden()
            if other and not by_device:
                extra, = [box for box in page.locator("#device-text-choices input").all()
                          if box.input_value() == other]
                extra.check()
            page.locator("#device-text-router").fill(spec)
            expect(page.locator("#device-text-duration")).to_be_hidden()
            page.locator("#device-text-pass").fill(password)
            page.locator("#device-text-consent").check()
            with page.expect_response(lambda r: r.url.endswith("/api/v1/desktop/device-inbox")) as captured:
                page.locator("#device-text-submit").click()
            row = page.locator("#device-text-messages article")
            result = captured.value.json()
            self.assertEqual(set(result), {"offers"})
            if private_renewal and action == "accept_received_inbox":
                # Distinguish missing delivery from an offer the UI failed to
                # display. Never include the response or contact IDs in logs.
                self.assertEqual(len(result["offers"]), 1, "Unexpected private renewal offer count from daemon")
            if other:
                expect(row).to_have_count(2)
                self.assertEqual(len(result["offers"]), 2)
                # Device results are ordered by expiry, not picker order.
                by_contact = {item["contact"]: item for item in result["offers"]}
                self.assertTrue(set(by_contact) == {contact, other})
                for index, target in enumerate((contact, other)):
                    item = by_contact[target] if by_device else result["offers"][index]
                    self.assertEqual(set(item), {"contact", "device", "own_device", "duration", "renewal", "setup_until"})
                    self.assertTrue(item["contact"] == target and item["device"] == key)
                    self.assertTrue(item["own_device"] and not item["renewal"] and item["duration"] == initial_duration)
                # Start with the additional contact. Return to the first
                # without reusing its sibling's approval or fallback code.
                for index, target in enumerate((other, contact)):
                    active = row.filter(has=page.locator("code", has_text=target)) if by_device else row.last
                    self.assertTrue(active.locator("code").all_text_contents() == [target, key])
                    active.get_by_role("button", name="Review this device").click()
                    expect(page.locator("#device-text-action")).to_have_value(action)
                    self.assertTrue(page.locator("#device-text-select").input_value() == target)
                    self.assertTrue(page.locator("#device-text-key").input_value() == key)
                    expect(page.locator("#device-text-output")).to_be_hidden()
                    expect(page.locator("#device-text-choices input")).to_have_count(0)
                    expect(page.locator("#device-text-pass")).to_have_value("")
                    expect(page.locator("#device-text-consent")).not_to_be_checked()
                    expect(page.locator("#device-text-duration")).to_have_value("preview")
                    if keep_sharing:
                        page.locator("#device-text-duration").select_option(initial_duration)
                    page.locator("#device-text-pass").fill(password)
                    page.locator("#device-text-consent").check()
                    page.locator("#device-text-submit").click()
                    expect(page.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
                    if index == 0:
                        page.get_by_role("button", name="Review remaining requests").click()
                        if by_device:
                            expect(page.locator("#device-text-action")).to_have_value("review_device_inbox")
                        expect(row).to_have_count(1)
                        self.assertFalse(page.locator("#device-text-code").input_value())
                return
            expect(row).to_have_count(1)
            offer, = result["offers"]
            if missed:
                self.assertIs(offer.pop("start_after_missed_setup"), True)
                expect(row).to_contain_text("Renewal without an active inbox")
            self.assertEqual(set(offer), {"device", "own_device", "duration", "renewal", "setup_until"})
            self.assertEqual(offer["duration"], duration or initial_duration)
            self.assertTrue(offer["own_device"] == action.startswith("forward_"))
            self.assertTrue(offer["renewal"] == bool(duration))
            self.assertTrue(row.locator("code").inner_text() == key)
            expect(row).to_contain_text("Finish setup by")
            expect(page.locator("#device-text-output")).to_be_hidden()
            row.get_by_role("button", name="Review this device").click()
            expect(page.locator("#device-text-action")).to_have_value(action)
            if missed:
                expect(page.locator("#device-text-submit")).to_have_text("Start inbox and confirm")
            expect(page.locator("#device-text-messages")).to_be_empty()
            self.assertTrue(page.locator("#device-text-key").input_value() == key)
            self.assertTrue(page.locator("#device-text-select").input_value() == contact)
            self.assertTrue(page.locator("#device-text-router").input_value() == spec)
            expect(page.locator("#device-text-pass")).to_have_value("")
            expect(page.locator("#device-text-consent")).not_to_be_checked()
            expect(page.locator("#device-text-duration")).to_have_value("preview")
            if duration or keep_sharing:
                page.locator("#device-text-duration").select_option(duration or initial_duration)
            page.locator("#device-text-pass").fill(password)
            page.locator("#device-text-consent").check()
            page.locator("#device-text-submit").click()

        def exercise_restored_profile():
            # Start with a working inbox. Its deadline must still be in the
            # future when the restored device tries both directions again.
            identity = dict(key=key, account=owner_id, peer=peer_id)
            phone.background()
            started = time.monotonic()
            code = phone.step("resume", **identity)["code"]
            owner.locator("#device-text-title").click()
            submit(owner, "approve_inbox", owner_pass, peer_id, code)
            accept_inbox(peer, handoff(owner))
            phone.step("start", peer=peer_id, multiple=True)
            expect(peer.locator("#message-timeline").get_by_text(
                "Started on the phone", exact=True)).to_have_count(1)
            phone.restart(database="profile_snapshot")
            owner.locator("#link-roster button").click()
            self.assertTrue(owner.locator("#link-revoke-id").inner_text() == key)
            owner.locator("#link-revoke-password").fill(owner_pass)
            owner.locator("#link-revoke-submit").click()
            expect(owner.locator("#link-owner-status")).to_contain_text("Revoked on this account")
            phone.step("sync_lock", other=other_id, cold=True, **identity)
            previous = phone.stop_for_restart()
            deadline = time.monotonic() + 25
            while True:
                roster = api(owner, "account/device-link", {"action": "list"})
                self.assertTrue(key in roster["revoked"] and key not in roster["devices"])
                if roster["pending_notice_contacts"].get(key) == 0:
                    break
                if time.monotonic() >= deadline:
                    self.fail("Contact did not acknowledge withdrawal")
                time.sleep(0.5)
            owner.close()
            original.stop()
            peer.close()
            contact_process.stop()
            _, current = reopen_original()
            recipient = reopen_contact()
            roster = api(current, "account/device-link", {"action": "list"})
            self.assertTrue(key in roster["revoked"] and key not in roster["devices"])
            send(recipient, "Only after revocation")
            expect(current.locator("#message-timeline").get_by_text(
                "Only after revocation", exact=True)).to_have_count(1, timeout=20000)
            phone.resume_after_stop(previous, database="profile_restore")
            phone.step("restored_inbox", **identity)
            phone.step("sync_lock", **identity)
            phone.restart()
            phone.step_without_router("restored_lock", **identity)
            self.assertLess(time.monotonic() - started, 900)
            for page in (current, recipient):
                messages = page.locator("#message-timeline")
                expect(messages.get_by_text("Only after revocation", exact=True)).to_have_count(1)
                expect(messages.get_by_text("From restored phone", exact=True)).to_have_count(0)

        def exercise_restored_link():
            # Both original chats have already opened on the phone. Keep a
            # stopped encrypted copy inside the disposable app's own storage.
            phone.restart(database="snapshot")
            owner.locator("#link-roster button").click()
            self.assertTrue(owner.locator("#link-revoke-id").inner_text() == key)
            owner.locator("#link-revoke-password").fill(owner_pass)
            owner.locator("#link-revoke-submit").click()
            expect(owner.locator("#link-owner-status")).to_contain_text("Revoked on this account")
            phone.step("sync_lock", peer=peer_id, other=other_id, key=key, account=owner_id, cold=True)
            phone.restart(database="restore")
            fresh = phone.step_without_router("relink_request", key=key, account=owner_id)
            self.assertTrue(fresh["key"] != key)
            phone.restart()
            phone.step("relink_pending", key=fresh["key"], account=owner_id,
                       code=fresh["code"], oldApproval=proof)
            owner.locator("#link-owner-request").fill(fresh["code"])
            owner.locator("#link-owner-device").fill(fresh["device_code"])
            expect(owner.locator("#link-owner-groups")).to_have_text(
                " ".join(fresh["key"][i:i + 8] for i in range(0, 64, 8)))
            owner.locator("#link-device-checked").check()
            owner.locator("#link-owner-password").fill(owner_pass)
            owner.locator("#link-approve button").click()
            expect(owner.locator("#link-owner-status")).to_contain_text("Approved.")
            update = phone.step("confirm", account=owner_id,
                                approval=owner.locator("#link-approval-code").input_value())
            expect(owner.locator("#link-first-copy code")).to_have_text(fresh["key"])
            self.assertTrue(owner.locator("#link-revoked code").inner_text() == key)
            owner.locator("#link-first-copy").get_by_role("button", name="Choose what to copy to this device").click()
            self.assertTrue(owner.locator("#history-device").input_value() == fresh["key"])
            owner.locator("#history-contact").select_option(peer_id)
            owner.locator("#history-request").fill(update["code"])
            owner.locator("#history-owner-pass").fill(owner_pass)
            owner.locator('button[value="history_export"]').click()
            expect(owner.locator("#history-output")).to_be_visible()
            phone.step("relink_done", key=fresh["key"], oldKey=key, peer=peer_id,
                       copy=owner.locator("#history-copy").input_value())

        def exercise_setup_pair():
            nonlocal owner, original, peer
            pair = dict(key=key, account=owner_id, peer=peer_id, other=other_id)
            preview = renew_across_expiry or history_inboxes
            search = {}
            if switch_saved_routers and phone.camera:
                # Only the original device can issue this group code, before
                # either inbox has approval. Reuse it after the desktop stops.
                review = api(owner, "desktop/device-inbox", {
                    "action": "review_chat_approvals_inbox", "linked": False, "account": owner_id,
                    "device": key, "contact": peer_id, "additional": [other_id], "passphrase": owner_pass,
                    "consent": True, "inbox_consent": True, "history_consent": True,
                })
                if review.get("contact_ids") != [peer_id, other_id] or review.get("device") != key:
                    raise RuntimeError("Unexpected search code selection")
                image = owner.evaluate("""rows => {
                    const canvas = document.createElement('canvas');
                    canvas.width = canvas.height = (rows.length + 8) * 6;
                    const ctx = canvas.getContext('2d');
                    ctx.fillStyle = 'white';
                    ctx.fillRect(0, 0, canvas.width, canvas.height);
                    ctx.fillStyle = 'black';
                    rows.forEach((row, y) => [...row].forEach((bit, x) => {
                        if (bit === '1') ctx.fillRect((x + 4) * 6, (y + 4) * 6, 6, 6);
                    }));
                    return canvas.toDataURL().split(',')[1];
                }""", review["contact_qr"])
                search = dict(qr=image, expected="WBG-INBOX-CONTACTS-1:" + peer_id + "," + other_id)
            if preview:
                phone.step("preview_pair", **pair)
            else:
                phone.step_without_router("interrupt_pair", **pair)
                phone.restart()
            owner.locator("#device-text-title").click()

            def review_pair():
                owner.locator("#device-text-action").select_option("review_inbox")
                owner.locator("#device-text-select").select_option(peer_id)
                extra, = [box for box in owner.locator("#device-text-choices input").all()
                          if box.input_value() == other_id]
                extra.check()
                owner.locator("#device-text-router").fill(spec)
                owner.locator("#device-text-pass").fill(owner_pass)
                owner.locator("#device-text-consent").check()
                with owner.expect_response(lambda r: r.url.endswith("/api/v1/desktop/device-inbox")) as response:
                    owner.locator("#device-text-submit").click()
                return response.value.json()["offers"]

            if not preview:
                self.assertFalse(review_pair())
                phone.step("retry_pair", **pair)
            offers = review_pair()
            self.assertEqual(len(offers), 2)
            self.assertTrue({item["contact"] for item in offers} == {peer_id, other_id})
            first_duration = "preview" if preview else "one_day"
            self.assertTrue(all(item["own_device"] and item["device"] == key and not item["renewal"]
                                and item["duration"] == first_duration for item in offers))
            deadline, = {item["setup_until"] for item in offers}
            self.assertTrue(time.time() < deadline <= time.time() + 900)
            previous = phone.stop_for_restart()
            if preview:
                if renew_across_expiry:
                    # Leave four minutes for approval after the previews expire.
                    print("Checking preview_window", flush=True)
                    time.sleep(max(0, deadline - 660 - time.time()))
                review_received(owner, owner_pass, peer_id, "forward_request_inbox", other=other_id)
                if history_inboxes:
                    owner.close()
                    original.stop()
                for recipient in (peer, second):
                    accept_inbox(recipient, None)
                if history_inboxes:
                    send(second, "While away")
                phone.resume_after_stop(previous)
                if history_inboxes:
                    phone.step("start", multiple=True, restarted=True, saved_setup=True, **pair)
                    phone.restart()
                    phone.step("history_reply", key=key, account=owner_id, peer=other_id)
                    expect(second.locator("#message-timeline").get_by_text(
                        "Direct from linked phone", exact=True)).to_have_count(1)
                    expect(peer.locator("#message-timeline")).not_to_contain_text("Direct from linked phone")
                    phone.restart()
                    phone.step_without_router("hold_draft", **pair)
                    previous = phone.stop_for_restart()
                    send(peer, "First with desktop off")
                    send(second, "Second with desktop off")
                    phone.resume_after_stop(previous)
                    phone.step("history_receive", search=bool(search), **pair)
                    for recipient in (peer, second):
                        expect(recipient.locator("#message-timeline")).not_to_contain_text("Before offline edit")
                    if switch_saved_routers:
                        # Keep the same phone session. A fresh desktop text must
                        # cross history while the local reply remains unsent.
                        phone.step("save_pair", search=bool(search), **search, **pair)
                        original, owner = reopen_original()
                        send(owner, "Back on desktop")
                        expect(peer.locator("#message-timeline")).to_contain_text("Back on desktop")
                        phone.step("sync_pair", search=bool(search), **pair)
                        owner.close()
                        original.stop()
                        phone.step("receive_again", **pair)
                        for recipient in (peer, second):
                            expect(recipient.locator("#message-timeline")).not_to_contain_text("Before offline edit")
                    phone.restart()
                    phone.step_without_router("review_history_queue", **pair)
                    # Keep the switch test on its history-only route. The
                    # interrupted send alone also exercises a saved inbox pin.
                    saved_queue = interrupt_send and not switch_saved_routers
                    if saved_queue:
                        phone.step("save_queue_route", **pair)
                        phone.restart()
                        phone.step_without_router("preview_draft_renewal", **pair)
                    replies = ("Held until retry", "Second queued reply")
                    for recipient in (peer, second):
                        for text in replies:
                            expect(recipient.locator("#message-timeline").get_by_text(text, exact=True)).to_have_count(0)
                    if interrupt_send:
                        # The router persists the first sealed reply while the
                        # contact is offline. Restart it before the contact
                        # can issue a receipt, keeping its address and pin.
                        peer.close()
                        contact_process.stop()
                        phone.step("begin_reviewed_send", **pair)
                        time.sleep(2)
                        interrupt_phone_wait("send_interrupted", peer_id)
                        if saved_queue:
                            phone.restart()
                            phone.step_without_router("review_late_receipt", **pair)
                        peer = reopen_contact()

                        def assert_first_only():
                            rows = api(peer, f"dms/{owner_id}/messages")["messages"]
                            self.assertTrue([row["body"] for row in rows if row["body"] in replies] == [replies[0]],
                                            "Expected only the first reply before releasing the draft")

                        expect(peer.locator("#message-timeline").get_by_text(
                            replies[0], exact=True)).to_have_count(1, timeout=15000)
                        assert_first_only()
                        print("Checking first_from_mailbox", flush=True)
                        phone.step("collect_late_receipt", **pair)
                        assert_first_only()
                        print("Checking draft_still_held", flush=True)
                    phone.step("release_draft", switched=switch_saved_routers, interrupted=interrupt_send,
                               forget_saved=saved_queue, **pair)
                    for text in replies:
                        expect(peer.locator("#message-timeline").get_by_text(text, exact=True)).to_have_count(1)
                        expect(second.locator("#message-timeline")).not_to_contain_text(text)
                    delivered = [row["body"] for row in api(peer, f"dms/{owner_id}/messages")["messages"]]
                    self.assertTrue(tuple(text for text in delivered if text in replies) == replies)
                    for recipient in (peer, second):
                        expect(recipient.locator("#message-timeline")).not_to_contain_text("Before offline edit")
                    phone.restart()
                    original, owner = reopen_original()
                    # Verify the owner's saved copies after the offline
                    # exchange, including the edited text and its recipient.
                    first_chat = ("Started on the phone", "First with desktop off", *replies)
                    if switch_saved_routers:
                        first_chat += ("Back on desktop",)
                    second_chat = ("While away", "Direct from linked phone", "Second with desktop off")
                    until = time.monotonic() + 25
                    while True:
                        complete = True
                        for contact, expected, excluded in ((peer_id, first_chat, second_chat),
                                                            (other_id, second_chat, first_chat)):
                            rows = api(owner, f"dms/{contact}/messages")["messages"]
                            texts = [row["body"] for row in rows]
                            self.assertFalse(any(text in texts for text in (*excluded, "Before offline edit")))
                            self.assertTrue(all(texts.count(text) <= 1 for text in expected))
                            if contact == peer_id and all(text in texts for text in replies):
                                self.assertLess(texts.index(replies[0]), texts.index(replies[1]))
                            complete &= all(text in texts for text in expected)
                        if complete:
                            break
                        if time.monotonic() >= until:
                            self.fail("The original desktop did not recover both chats")
                        time.sleep(0.25)
                    print("Checking owner_caught_up", flush=True)
                    open_links(owner)
                    owner.locator("#device-text-title").click()
                    phone.step("history_renew", duration="one_day", **pair)
                else:
                    phone.step("renew_group", cold=True, duration="one_day", **pair)
            else:
                print("Both retried requests arrived. Waiting for the original approval deadline.", flush=True)
                time.sleep(max(0, deadline + 2 - time.time()))
                phone.resume_after_stop(previous)
                phone.step("recover_pair", **pair)
            renewals = review_pair()
            self.assertEqual(len(renewals), 2)
            self.assertTrue({item["contact"] for item in renewals} == {peer_id, other_id})
            self.assertTrue(all(item["own_device"] and item["device"] == key and item["renewal"]
                                and item["duration"] == "one_day" and item["setup_until"] > deadline
                                for item in renewals))
            if history_inboxes:
                self.assertLess(time.time(), deadline)
                return
            if renew_across_expiry:
                self.assertLess(time.time(), deadline)
                previous = phone.stop_for_restart()
                print("Checking pending_across_expiry", flush=True)
                time.sleep(max(0, deadline + 4 - time.time()))
                self.assertTrue(all(deadline < time.time() < offer["setup_until"] for offer in renewals))
                phone.resume_after_stop(previous)
            else:
                phone.restart()
            phone.step("retry_renewals", across=renew_across_expiry, **pair)
            retried = review_pair()
            self.assertEqual(len(retried), 2)
            self.assertTrue({item["contact"]: item for item in retried} ==
                            {item["contact"]: item for item in renewals})
            previous = phone.stop_for_restart()
            for contact in (other_id, peer_id):
                review_received(owner, owner_pass, contact, "forward_renewal_inbox", "one_day")
                expect(owner.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
            accept_recovered_pair(previous, pair)

        def accept_recovered_pair(previous, pair):
            owner.close()
            original.stop()
            for recipient, message in ((peer, "First after recovery"), (second, "Second after recovery")):
                open_links(recipient)
                if not recipient.locator("#device-text[open]").count():
                    recipient.locator("#device-text-title").click()
                review_received(recipient, peer_pass, owner_id, "accept_received_inbox", "one_day", missed=True)
                expect(recipient.locator("#device-text-status")).to_contain_text("Renewal accepted")
                recipient.locator("#modal-vault [data-close-modal]").click()
                send(recipient, message)
            phone.resume_after_stop(previous)
            if renew_across_expiry:
                phone.step("confirm_only", **pair)
                phone.restart()
                phone.step("receive_renewed", **pair)
            else:
                phone.step("fetch_pair", privateRecovery=recover_private_setup, **pair)

        def renew_private_setup(pair):
            # Leave both original requests on the phone. A cold restart
            # after the real approval window must offer fresh renewals.
            held = phone.step("pairrequest", labPair=True, missedSetup=True, holdCodes=True, **pair)
            self.assertFalse({"code", "nextCode"} & held.keys())
            previous = phone.stop_for_restart()
            print("Checking private_approval_expiry", flush=True)
            time.sleep(902)
            phone.resume_after_stop(previous)
            drafts = phone.step("pairrenew", missedSetup=True, holdCodes=True, **pair)
            self.assertFalse({"code", "nextCode"} & drafts.keys())
            phone.restart()
            renewed = phone.step("pairrenew", recoverRenewals=True, **pair)
            self.assertTrue(renewed["code"] != renewed["nextCode"])
            previous = phone.stop_for_restart()
            for contact, field in [(peer_id, "code"), (other_id, "nextCode")]:
                submit(owner, "send_approval_inbox", owner_pass, contact, renewed[field], duration="one_day")
                expect(owner.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
            accept_recovered_pair(previous, pair)
            for page, expected, wrong in [(peer, "First recovered reply", "Second recovered reply"),
                                          (second, "Second recovered reply", "First recovered reply")]:
                timeline = page.locator("#message-timeline")
                expect(timeline.get_by_text(expected, exact=True)).to_have_count(1)
                expect(timeline.get_by_text(wrong, exact=True)).to_have_count(0)

        def exercise_new_messages_only():
            # The linked phone never imports contact names, chat history or a
            # copy of the original vault. All codes come from the two clients.
            pair = dict(key=key, account=owner_id, peer=peer_id, other=other_id)
            ids = {peer_id, other_id}
            view = owner.locator("#device-text-messages")

            def choose_chats(picker):
                picker.locator("summary").click()
                selected = []
                for box in picker.locator('input[type="checkbox"]').all():
                    expect(box).not_to_be_checked()
                    if box.input_value() in ids:
                        selected.append(box.input_value())
                        box.check()
                self.assertTrue(len(selected) == 2 and set(selected) == ids)
                picker.get_by_role("button", name="Review 2 chats", exact=True).click()
                return selected

            def confirm_review():
                expect(owner.locator("#device-text-pass")).to_have_value("")
                expect(owner.locator("#device-text-consent")).not_to_be_checked()
                owner.locator("#device-text-pass").fill(owner_pass)
                owner.locator("#device-text-consent").check()
                owner.locator("#device-text-submit").click()
                expect(owner.locator("#device-text-submit")).to_be_enabled()
                expect(owner.locator("#device-text-pass")).to_have_value("")

            def qr(panel):
                panel.locator("summary").click()
                canvas = panel.locator("canvas")
                expect(canvas).to_be_visible()
                # CSS can size the canvas while the router invitation is
                # still loading. Its bitmap has zero width until painted.
                expect(canvas).to_have_attribute("width", re.compile(r"^[1-9][0-9]*$"))
                return canvas.evaluate("e => e.toDataURL().split(',')[1]")

            owner.locator("#link-first-copy").get_by_role("button", name="Set up new messages only").click()
            ordered = choose_chats(owner.locator("#device-text-chat-picker"))
            confirm_review()
            source = view.locator("details:not(.contact-router)")
            setup = qr(source)
            if contact_list:
                # The list disappears when the original opens the router.
                # Use only IDs actually displayed for this device.
                displayed = source.locator("code").inner_text()
                self.assertTrue(displayed == ",".join(ordered))
                phone.step("pairlist", ids=displayed, peer=ordered[0], other=ordered[1])
            else:
                phone.step("paircontact", peer=ordered[0], qr=setup, expected="WBG-INBOX-CONTACTS-1:" + ",".join(ordered))
            if recover_private_setup:
                phone.step("pairform", peer=ordered[0], other=ordered[1], byId=True, group=True,
                           labPair=True, missedSetup=True)
                renew_private_setup(pair)
                return
            router = view.locator(".contact-router")
            route = qr(router)
            self.assertTrue(router.locator("code").inner_text() == spec)
            phone.step("pairform", peer=ordered[0], other=ordered[1], byId=True, group=True)
            if contact_list:
                # Never feed either request back into the restored app.
                phone.step("pairrequest", qr=route, **pair)
                phone.restart()
                phone.step("pairrecover", choosePending=True, **pair)
            requests = phone.step("pairrequest", qr=route, shareNow=True, **pair)
            self.assertTrue(requests["code"] != requests["nextCode"])
            stopped = phone.stop_for_restart()
            approvals = {}
            for contact, field in [(peer_id, "code"), (other_id, "nextCode")]:
                submit(owner, "approve_inbox", owner_pass, contact, requests[field], duration="preview")
                approvals[contact] = handoff(owner)
            self.assertTrue(approvals[peer_id] != approvals[other_id])

            # Use a fresh, search-only QR from the approved device list.
            owner.locator("#link-roster li").filter(has_text=key).get_by_role("button", name="Manage device…").click()
            owner.locator("#link-inbox-approvals").click()
            expect(owner.locator("#device-text-action")).to_have_value("review_approvals_inbox")
            confirm_review()
            picker = view.locator("details").filter(has_text="Find approved chats on the linked phone")
            selected = choose_chats(picker)
            expect(owner.locator("#device-text-submit")).to_have_text("Prepare search QR")
            self.assertTrue(view.locator("code").first.inner_text() == key)
            confirm_review()
            search = qr(view.locator("details").filter(has_text="Show search QR"))
            owner.close()
            original.stop()
            accept_inbox(peer, approvals[peer_id])
            send(peer, "While Android was stopped")
            phone.resume_after_stop(stopped)
            phone.step("pairresume", **pair)
            phone.step("pairreceive", qr=route, **pair)
            phone.restart()
            phone.step("pairreuse", **pair)
            accept_inbox(second, approvals[other_id])
            phone.step("pairready", nameInbox=True, **pair)
            send(second, "Second chat while offline")
            phone.restart()
            phone.step("pairfind", **pair)
            phone.step("pairfound", qr=search, contactIds=selected,
                       expected="WBG-FIND-CONTACTS-1:" + ",".join(selected), **pair)
            phone.step("pairreply", fromSearch=True, peer=peer_id, key=key, account=owner_id)
            phone.restart()
            phone.step("pairreply", second=True, peer=other_id, key=key, account=owner_id)
            for page, expected, wrong in [(peer, "Reply from linked Android", "Second Android reply"),
                                          (second, "Second Android reply", "Reply from linked Android")]:
                timeline = page.locator("#message-timeline")
                expect(timeline.get_by_text(expected, exact=True)).to_have_count(1)
                expect(timeline.get_by_text(wrong, exact=True)).to_have_count(0)

            _, reopened = reopen_original()
            open_links(reopened)
            reopened.locator("#link-roster li").filter(has_text=key).locator("button").click()
            self.assertTrue(reopened.locator("#link-revoke-id").inner_text() == key)
            reopened.locator("#link-revoke-password").fill(owner_pass)
            reopened.locator("#link-revoke-submit").click()
            expect(reopened.locator("#link-owner-status")).to_contain_text("Revoked on this account")
            phone.step("revoke", notice=reopened.locator("#link-approval-code").input_value(), qr=desktop_qr(reopened))
            phone.background(after_revocation=True)
            phone.step("revoked", key=key)

        def exercise_receive_groups():
            # No shared history import. Every copy on the phone must arrive
            # through that contact's independently approved inbox.
            phone.step("confirm", approval=proof, account=owner_id, inboxes_only=True)
            phone.restart()
            phone.step_without_router("groups_first", key=key, account=owner_id)
            ids = [contact for _, _, contact in group_peers]
            if phone.camera:
                # Take the second contact's QR before issuing any grants.
                owner.locator("#link-first-copy").get_by_role("button", name="Set up new messages only").click()
                owner.locator("#device-text-select").select_option(ids[1])
                owner.locator("#device-text-pass").fill(owner_pass)
                owner.locator("#device-text-consent").check()
                owner.locator("#device-text-submit").click()
                review = owner.locator("#device-text-messages")
                expect(review.locator("article code")).to_have_text(key)
                review.get_by_text("Show contact ID for a linked phone", exact=True).click()
                canvas = review.locator("details:not(.contact-router) canvas")
                expect(canvas).to_be_visible()
                image = canvas.evaluate("e => e.toDataURL().split(',')[1]")
                route = review.locator(".contact-router")
                route.locator("summary").click()
                expect(route.locator("code")).to_have_text(spec)
                router_image = route.locator("canvas").evaluate("e => e.toDataURL().split(',')[1]")
            else:
                owner.locator("#device-text-title").click()
            for count, (_, page, contact) in enumerate(group_peers, start=1):
                if phone.camera and count == 2:
                    phone.restart()
                    phone.step_without_router("groups_find", key=key, account=owner_id, peer=ids[0])
                    phone.step_without_router("groups_scan", qr=image, expected="WBG-INBOX-CONTACT-1:" + contact,
                                              peer=contact)
                request = phone.step("second", peer=contact)["code"]
                if count == 3:
                    # Both earlier grants and this unfinished setup are now
                    # in the vault. No router address has been saved.
                    phone.restart()
                    phone.step_without_router("groups_reopen", key=key, account=owner_id, peer=contact)
                submit(owner, "approve_inbox", owner_pass, contact, request)
                accept_inbox(page, handoff(owner))
                phone.step("groups_ready", peer=contact, peers=ids[:count], recheck=phone.camera and count == 2)
            owner.close()
            original.stop()
            phone.restart()
            labels = [f"Group text {i}" for i in range(len(ids))]
            # The vault orders inboxes by issue time, not by alias. Leave
            # one member of the actual first four waiting for a new text.
            directory = dict(key=key, account=owner_id, peers=ids)
            if phone.camera:
                contact = group_peers[1][1]
                timeline = contact.locator("#message-timeline")
                phone.step_without_router("groups_compose", peer=ids[1], **directory)
                phone.step("groups_quiet", peer=ids[1], qr=router_image, expected=spec)
                send(contact, "First while writing")
                phone.step("groups_incoming", peer=ids[1])
                expect(timeline.get_by_text("After first check", exact=True)).to_have_count(0)
                phone.step("groups_confirm", peer=ids[1])
                expect(timeline.get_by_text("After first check", exact=True)).to_have_count(1, timeout=20000)
                phone.restart()
            last = phone.step_without_router("groups_draft", **directory)["last"]
            self.assertIn(last, ids)
            phone.restart()
            selection = phone.step_without_router("groups_select", peer=last, **directory)
            self.assertEqual(selection["last"], last)
            waiting = selection["waiting"]
            self.assertTrue(waiting in ids)
            saved = phone.step("groups_remember", last=selection["last"])["saved"]
            for (_, page, contact), text in zip(group_peers, labels):
                if contact != waiting:
                    send(page, text)
            phone.step("groups_wait")
            # Allow the three receivers to finish their quiet interval
            # while the fourth is still listening in its 30-second window.
            time.sleep(15)
            interrupt_phone_wait("groups_interrupted", waiting)
            index = ids.index(waiting)
            send(group_peers[index][1], labels[index])
            phone.step("retry_listen", peer=waiting, incoming=True)
            phone.step("groups_last", peer=selection["last"])
            phone.restart()
            phone.step_without_router("groups_saved", peer=selection["last"], saved=saved, **directory)
            phone.restart()
            held_peer = group_peers[ids.index(last)][1]
            while_writing = ("While editing the held reply", "While writing a follow-up")
            for step, text in zip(("groups_edit", "groups_followup"), while_writing):
                send(held_peer, text)
                phone.step(step, peer=last, **directory)
            for draft in ("Held through group checks", "Still held after editing", "Unsent second reply"):
                expect(held_peer.locator("#message-timeline")).not_to_contain_text(draft)
            # Choose a saved inbox while disconnected. The chat with a
            # held draft must be absent even though it also has a router.
            recipient = next(contact for contact in saved if contact != last)
            phone.restart()
            phone.step_without_router("groups_write", peer=recipient, held=last, **directory)
            phone.step("groups_send", peer=recipient)
            message = "From the linked composer"
            target = group_peers[ids.index(recipient)][1]
            expect(target.locator("#message-timeline").get_by_text(message, exact=True)).to_have_count(1, timeout=20000)
            # Two chats now have independent queues. Release only the new
            # draft, through an address that has never been saved for it.
            unsaved = next(contact for contact in ids if contact not in saved)
            queued = "From the offline queue"
            destination = group_peers[ids.index(unsaved)][1].locator("#message-timeline")
            phone.restart()
            phone.step_without_router("groups_write", peer=unsaved, held=last, queue=True, **directory)
            phone.restart()
            send(group_peers[ids.index(unsaved)][1], "Check before sending")
            phone.step("groups_receive_draft", peer=unsaved, held=last, **directory)
            expect(destination.get_by_text("Before queue review", exact=True)).to_have_count(0)
            phone.restart()
            phone.step_without_router("groups_preview", peer=unsaved, held=last, **directory)
            expect(destination.get_by_text(queued, exact=True)).to_have_count(0)
            phone.step("groups_release", peer=unsaved, held=last)
            expect(destination.get_by_text(queued, exact=True)).to_have_count(1, timeout=20000)
            # Two addresses for the same pinned router must stay separate.
            # Only the driver owns the extra mapping, including after restart.
            port = int(spec.split("#")[0].split(":")[1])
            alternate = 45873 if port != 45873 else 45874
            route = spec.replace(f":{port}#", f":{alternate}#")
            pair = [contact for contact in ids if contact not in saved]
            self.assertEqual(len(pair), 2)
            phone.reverse(f"tcp:{alternate}", port)
            phone.step("groups_save_pair", pair=pair, route=route)
            phone.restart()
            for contact in (pair[0], last):
                send(group_peers[ids.index(contact)][1], "After route split")
            phone.reverse(f"tcp:{alternate}", port)
            phone.step("groups_routes", pair=pair, saved=saved, held=last, route=route, **directory)
            _, reopened = reopen_original()
            for i, (alias, page, _) in enumerate(group_peers):
                reopened.locator("#contacts-list").get_by_text(alias, exact=True).click()
                for client in (page, reopened):
                    timeline = client.locator("#message-timeline")
                    expect(timeline.get_by_text(labels[i], exact=True)).to_have_count(1, timeout=20000)
                    expect(timeline.get_by_text(re.compile(r"^Group text \d+$"))).to_have_count(1)
                    expect(timeline.get_by_text("After route split", exact=True)).to_have_count(
                        1 if ids[i] in (pair[0], last) else 0, timeout=20000)
                    for text in while_writing:
                        expect(timeline.get_by_text(text, exact=True)).to_have_count(
                            1 if ids[i] == last else 0, timeout=20000)
                    expect(timeline.get_by_text(message, exact=True)).to_have_count(
                        1 if ids[i] == recipient else 0, timeout=20000)
                    expect(timeline.get_by_text(queued, exact=True)).to_have_count(
                        1 if ids[i] == unsaved else 0, timeout=20000)
                    expect(timeline.get_by_text("Check before sending", exact=True)).to_have_count(
                        1 if ids[i] == unsaved else 0, timeout=20000)
                    expect(timeline).not_to_contain_text("Before queue review")
                    if phone.camera:
                        for text in ("First while writing", "After first check"):
                            expect(timeline.get_by_text(text, exact=True)).to_have_count(1 if i == 1 else 0)
                    for draft in ("Before offline restart", "Held through group checks", "Still held after editing",
                                  "Unsent second reply", "Discard this follow-up"):
                        expect(timeline).not_to_contain_text(draft)
            open_links(reopened)
            reopened.locator("#link-roster button").click()
            self.assertTrue(reopened.locator("#link-revoke-id").inner_text() == key)
            reopened.locator("#link-revoke-password").fill(owner_pass)
            reopened.locator("#link-revoke-submit").click()
            expect(reopened.locator("#link-owner-status")).to_contain_text("Revoked on this account")
            phone.step("revoke", notice=reopened.locator("#link-approval-code").input_value())
            # The revocation scanner is no longer present on this screen.
            phone.background(after_revocation=True)
            phone.step("revoked", key=key)

        def exercise_expiry():
            # One real approval window covers two expired replies and a
            # separate day-long request which neither desktop receives.
            phone.step("miss_day", peer=offline_id, duration="one_day")
            owner.locator("#device-text-title").click()
            for contact, page, process in ((peer_id, peer, contact_process), (other_id, second, second_process)):
                request = phone.step("second", peer=contact)["code"]
                submit(owner, "approve_inbox", owner_pass, contact, request)
                accept_inbox(page, handoff(owner))
                phone.step("ready_for_expiry", peer=contact)
                page.close()
                process.stop()
                phone.step("queue_expiry", peer=contact)
            previous = phone.stop_for_restart()
            owner.close()
            original.stop()
            print("Waiting for both replies and the approval window to expire", flush=True)
            time.sleep(902)
            source_process, source = reopen_original()
            _, recipient = launch("offline-peer")
            recipient.locator("#gate-unlock-passphrase").fill(peer_pass)
            recipient.locator("#gate-unlock-button").click()
            recipient.locator("#contacts-list").get_by_text("pilot", exact=True).click()
            identity = dict(key=key, account=owner_id, peer=offline_id, other=peer_id)
            phone.resume_after_stop(previous)
            phone.step("review_expired", **identity, second=other_id)
            phone.step("recover_setup", peer=offline_id, duration="one_day")
            previous = phone.stop_for_restart()
            open_links(source)
            source.locator("#device-text-title").click()
            review_received(source, owner_pass, offline_id, "forward_renewal_inbox", "one_day")
            expect(source.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
            source.close()
            source_process.stop()
            open_links(recipient)
            recipient.locator("#device-text-title").click()
            submit(recipient, "accept_received_inbox", peer_pass, owner_id, duration="one_day")
            expect(recipient.locator("#device-text-status")).to_contain_text("No matching renewal ready")
            review_received(recipient, peer_pass, owner_id, "accept_received_inbox", "one_day", missed=True)
            expect(recipient.locator("#device-text-status")).to_contain_text("Renewal accepted")
            recipient.locator("#modal-vault [data-close-modal]").click()
            send(recipient, "After renewal")
            phone.resume_after_stop(previous)
            phone.step("fetch_renewal", **identity)
            phone.step("expiry_done", peer=offline_id)
            expect(recipient.locator("#message-timeline").get_by_text("Renewed reply", exact=True)).to_have_count(1)
            _, source = reopen_original()
            source.locator("#contacts-list").get_by_text("shore", exact=True).click()
            for text in ("After renewal", "Renewed reply"):
                expect(source.locator("#message-timeline").get_by_text(text, exact=True)).to_have_count(1, timeout=20000)

        def retry_signal(page, confirmation):
            # The phone and original are both stopped. Wait out the original
            # one-minute window, then review the missed delivery without a code.
            print("Checking missed_" + ("confirmation" if confirmation else "setup"), flush=True)
            time.sleep(61)
            open_links(page)
            if not page.locator("#device-text[open]").count():
                page.locator("#device-text-title").click()
            page.locator("#device-text-action").select_option("review_inbox")
            page.locator("#device-text-select").select_option(owner_id)
            page.locator("#device-text-router").fill(spec)
            page.locator("#device-text-pass").fill(peer_pass)
            page.locator("#device-text-consent").check()
            with page.expect_response(lambda r: r.url.endswith("/api/v1/desktop/device-inbox")) as captured:
                page.locator("#device-text-submit").click()
            result = captured.value.json()
            self.assertEqual(set(result), {"offers", "retries"})
            self.assertFalse(result["offers"])
            retry, = result["retries"]
            self.assertEqual(set(retry), {"contact", "device", "expires_at", "review"})
            self.assertTrue(retry["contact"] == owner_id and retry["device"] == key)
            self.assertEqual(set(retry["review"]), {"issued", "attempt_until", "confirmation"})
            self.assertIs(retry["review"]["confirmation"], confirmation)
            row = page.locator("#device-text-messages article")
            expect(row).to_have_count(1)
            self.assertTrue(row.locator("code").all_text_contents() == [owner_id, key])
            row.get_by_role("button", name="Review retry").click()
            action = "retry_confirmation_inbox" if confirmation else "retry_setup_inbox"
            expect(page.locator("#device-text-action")).to_have_value(action)
            self.assertTrue(page.locator("#device-text-key").input_value() == key)
            self.assertTrue(page.locator("#device-text-select").input_value() == owner_id)
            self.assertTrue(page.locator("#device-text-router").input_value() == spec)
            expect(page.locator("#device-text-pass")).to_have_value("")
            expect(page.locator("#device-text-consent")).not_to_be_checked()
            for field in ("duration", "input", "output"):
                expect(page.locator("#device-text-" + field)).to_be_hidden()
            page.locator("#device-text-pass").fill(peer_pass)
            page.locator("#device-text-consent").check()
            page.locator("#device-text-submit").click()
            expect(page.locator("#device-text-status")).to_contain_text("retry queued until")
            page.locator("#modal-vault [data-close-modal]").click()

        def accept_inbox(page, approval):
            open_links(page)
            page.locator("#device-text-title").click()
            if approval is None:
                submit(page, "accept_request_inbox", peer_pass, owner_id, duration="one_day")
                expect(page.locator("#device-text-status")).to_contain_text("No matching new inbox approval")
                expect(page.locator("#device-text-input")).to_be_hidden()
                review_received(page, peer_pass, owner_id, "accept_request_inbox")
            else:
                submit(page, "accept_inbox", peer_pass, owner_id, approval)
            expect(page.locator("#device-text-status")).to_contain_text("Inbox accepted")
            page.locator("#modal-vault [data-close-modal]").click()

        def offline_exchange():
            # Keep codes out of arguments, output and logs. These are stopped
            # disposable profiles, separate from both live inbox contacts.
            import pexpect

            cli = str(locate_wbg_binary("wbg"))
            root = self.temp_dir
            request, approval, first, reply = (
                root / name for name in ("request", "approval", "first", "reply")
            )

            def convert(action, folder, code=""):
                result = subprocess.run(
                    [cli, "device", action, folder, "--consent"], input=code, text=True,
                    capture_output=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, action)
                return result.stdout.strip()

            def terminal(action, *folders):
                approving = action == "approve"
                args = ["device", "chat" if approving else "peer", action,
                        str(root / ("original" if approving else "offline-peer")), *map(str, folders)]
                answers = [offline_id if approving else owner_id, key]
                if action in ("approve", "accept"):
                    answers.append("ALLOW")
                answers.append(owner_pass if approving else peer_pass)
                if action == "send":
                    answers.append("Offline from shore")
                with pexpect.spawn(cli, args, timeout=12, encoding="utf-8", echo=False) as child:
                    try:
                        for answer in answers:
                            child.expect_exact("(hidden) ")
                            child.sendline(answer)
                        child.expect(pexpect.EOF)
                        text = child.before
                    except (pexpect.TIMEOUT, pexpect.EOF):
                        # The terminal buffer can contain identifiers or text.
                        raise AssertionError(f"Offline {action} stopped before completion") from None
                    child.close()
                    self.assertEqual(child.exitstatus, 0, action)
                    if action == "read":
                        self.assertEqual(text.count("Offline from phone"), 1)

            code = phone.step("codes", key=key, account=owner_id, peer=offline_id)["code"]
            convert("from-code", request, code)
            terminal("approve", request, approval)
            terminal("accept", approval)
            terminal("send", first)
            response = phone.step("exchange", peer=offline_id, copy=convert("to-code", first))
            convert("from-code", reply, response["code"])
            terminal("read", reply)

        def recover_with_contact():
            # The original process is stopped. Keep its pre-revocation vault
            # and use the same local router and verified contact after restore.
            profile = self.temp_dir / "original"
            backup = self.temp_dir / "before-revocation"
            backup.mkdir(mode=0o700)
            for name in ("vault.db", "vault.salt"):
                shutil.copy2(profile / name, backup / name)
            process, current = reopen_original()
            open_links(current)
            current.locator("#device-text-title").click()
            submit(current, "recover_inbox", owner_pass, peer_id)
            expect(current.locator("#device-text-status")).to_contain_text(
                "No signed revocation received", timeout=16000,
            )
            expect(current.locator("#link-roster code")).to_have_text(key)
            expect(current.locator("#link-roster")).not_to_contain_text("Paused")
            current.locator("#link-roster button").click()
            current.locator("#link-revoke-password").fill(owner_pass)
            current.locator("#link-revoke-submit").click()
            expect(current.locator("#link-owner-status")).to_contain_text("Revoked on this account")
            notice = current.locator("#link-approval-code").input_value()
            current.locator("#modal-vault [data-close-modal]").click()
            send(current, "After withdrawal")
            expect(peer.locator("#message-timeline")).to_contain_text("After withdrawal", timeout=15000)
            current.close()
            process.stop()
            for name in ("vault.db", "vault.salt"):
                (backup / name).replace(profile / name)

            process, restored = reopen_original()
            open_links(restored)
            expect(restored.locator("#link-roster code")).to_have_text(key)
            expect(restored.locator("#link-roster")).to_contain_text("Paused")
            expect(restored.locator("#link-roster-label")).to_contain_text("Existing inboxes may still work")
            restored.locator("#device-text-title").click()
            submit(restored, "recover_inbox", owner_pass, peer_id)
            expect(restored.locator("#device-text-status")).to_contain_text(
                "Revoked on this account", timeout=16000,
            )
            expect(restored.locator("#link-roster code")).to_have_count(0)
            expect(restored.locator("#link-revoked code")).to_have_text(key)
            restored.close()
            process.stop()
            _, reopened = reopen_original()
            open_links(reopened)
            reopened.locator("#link-revoked button").click()
            reopened.locator("#link-revoke-password").fill(owner_pass)
            reopened.locator("#link-revoke-submit").click()
            expect(reopened.locator("#link-owner-result")).to_be_visible()
            self.assertTrue(reopened.locator("#link-approval-code").input_value() == notice)
            linked.locator("#link-notice").fill(notice)
            linked.locator("#link-apply-password").fill(linked_pass)
            linked.locator("#link-apply button").click()
            expect(linked.locator("#link-new-status")).to_contain_text("revoked")
            expect(linked.locator("#device-text")).to_be_hidden()

        def grant_initial_sync(request, additional=None):
            owner.locator("#link-first-copy").get_by_role("button", name="Review sync for this device").click()
            expect(owner.locator("#link-owner-result")).to_be_hidden()
            expect(owner.locator("#device-text-action")).to_have_value("review_device_history")
            self.assertTrue(owner.locator("#device-text-key").input_value() == key)
            password = owner.locator("#device-text-pass")
            consent = owner.locator("#device-text-consent")
            expect(password).to_have_value("")
            expect(consent).not_to_be_checked()
            password.fill(owner_pass)
            consent.check()
            owner.locator("#device-text-submit").click()
            new_chat = owner.locator("#device-text-messages select")
            expect(new_chat).to_have_value("")
            new_chat.select_option(peer_id)
            expect(owner.locator("#device-text-messages code")).to_have_text(peer_id)
            owner.locator("#device-text-messages").get_by_role("button", name="Set up sharing").click()
            expect(owner.locator("#device-text-action")).to_have_value("share_history")
            self.assertTrue(owner.locator("#device-text-key").input_value() == key)
            self.assertTrue(owner.locator("#device-text-select").input_value() == peer_id)
            expect(password).to_have_value("")
            expect(consent).not_to_be_checked()
            owner.locator("#device-text-router").fill(spec)
            owner.locator("#device-text-input").fill(request)
            if additional:
                extra = owner.locator("#device-text-choices input").all()
                self.assertFalse(any(box.is_checked() for box in extra))
                choice, = [box for box in extra if box.input_value() == additional]
                choice.check()
            password.fill(owner_pass)
            consent.check()
            owner.locator("#device-text-submit").click()
            expect(owner.locator("#device-text-output")).to_be_visible()

        def review_after_copy():
            owner.get_by_role("button", name="Review inbox requests for this device").click()
            expect(owner.locator("#device-text-action")).to_have_value("review_device_inbox")
            self.assertTrue(owner.locator("#device-text-key").input_value() == key)
            self.assertTrue(owner.locator("#device-text-router").input_value() == spec)
            expect(owner.locator("#device-text-select")).to_be_hidden()
            expect(owner.locator("#device-text-output")).to_be_hidden()
            self.assertFalse(owner.locator("#device-text-code").input_value())
            expect(owner.locator("#device-text-qrs")).to_be_empty()
            expect(owner.locator("#device-text-pass")).to_have_value("")
            expect(owner.locator("#device-text-consent")).not_to_be_checked()
            owner.locator("#device-text-pass").fill(owner_pass)
            owner.locator("#device-text-consent").check()
            owner.locator("#device-text-submit").click()
            row = owner.locator("#device-text-messages article")
            expect(row).to_have_count(1)
            self.assertTrue(row.locator("code").all_text_contents() == [peer_id, key])
            row.get_by_role("button", name="Review this device").click()
            expect(owner.locator("#device-text-action")).to_have_value("forward_request_inbox")
            self.assertTrue(owner.locator("#device-text-select").input_value() == peer_id)
            expect(owner.locator("#device-text-pass")).to_have_value("")
            expect(owner.locator("#device-text-consent")).not_to_be_checked()

        def import_names(count):
            owner.set_viewport_size({"width": 375, "height": 760})
            if count > 4:
                owner.locator("#link-roster").get_by_role("button", name="Manage device…").click()
                expect(owner.locator("#link-first-copy")).to_be_empty()
                expect(owner.locator("#link-revoke-id")).to_have_text(key)
                source = owner.locator("#link-device-setup")
            else:
                source = owner.locator("#link-first-copy")
            source.get_by_role("button", name="Choose contacts without texts").click()
            expect(owner.locator("#history-contact")).to_have_value("contacts-only")
            expect(owner.locator("#history-device")).to_have_value(key)
            expect(owner.locator("#history-request")).to_have_value("")
            expect(owner.locator("#history-owner-pass")).to_have_value("")
            owner.locator("#history-request").fill(linked.locator("#history-request-code").input_value())
            export = owner.locator('button[value="history_export"]')
            password = owner.locator("#history-owner-pass")
            password.fill(owner_pass)
            export.click()
            expect(owner.locator("#history-owner-status")).to_contain_text("Select at least one")
            expect(owner.locator("#history-output")).to_be_hidden()
            choices = owner.locator("#history-choices input")
            expect(choices).to_have_count(count)
            search = owner.locator("#history-names-search")
            visible = owner.locator("#history-choices label:visible")
            for choice in choices.all():
                expect(choice).not_to_be_checked()
                search.fill(choice.input_value())
                search.press("Enter")
                expect(choice).to_be_visible()
                password.fill(owner_pass)
                choice.check()
                expect(password).to_have_value("")
            search.fill("no matching contact")
            expect(visible).to_have_count(count)
            expect(owner.locator("#history-names-count")).to_contain_text(f"{count} of 16 selected")
            owner.locator("#history-names-review").click()
            expect(search).to_have_value("")
            expect(visible).to_have_count(count)
            self.assertTrue(owner.locator("#history-more").evaluate("e => e.scrollWidth <= e.clientWidth"))
            owner.set_viewport_size({"width": 1280, "height": 800})
            password.fill(owner_pass)
            export.click()
            expect(owner.locator("#history-owner-status")).to_contain_text("without texts")
            linked.locator("#history-sealed").fill(owner.locator("#history-copy").input_value())
            owner.locator("#history-owner > summary").click()
            linked.locator("#history-target-pass").fill(linked_pass)
            linked.locator('button[value="history_import"]').click()
            expect(linked.locator("#history-target-status")).to_contain_text(f"Contacts updated without texts ({count})")
            expect(linked.locator("#link-first-share")).to_be_hidden()
            expect(linked.locator("#history-view")).to_be_empty()
            expect(linked.locator("#history-saved option")).to_have_count(count)

        def choose_copied_inboxes(peers):
            linked.set_viewport_size({"width": 375, "height": 760})
            import_names(len(peers))
            picker = linked.locator("#history-imported-inboxes")
            boxes = picker.locator('input[type="checkbox"]')
            expect(boxes).to_have_count(5)
            self.assertTrue({box.input_value() for box in boxes.all()} == set(peers))
            # Skip the middle contact. Searches must keep checked IDs visible.
            selected = [boxes.nth(i).input_value() for i in (0, 1, 3, 4)]
            search = picker.locator('input[type="search"]')
            for contact in selected:
                search.fill(contact)
                box, = [item for item in boxes.all() if item.input_value() == contact]
                box.check()
            expect(picker.locator("label:visible")).to_have_count(4)
            search.fill("")
            expect(boxes.nth(2)).to_be_disabled()
            self.assertTrue(picker.evaluate("e => e.scrollWidth <= e.clientWidth"))
            picker.get_by_role("button", name="Review 4 inboxes").click()
            expect(linked.locator("#device-text-action")).to_have_value("request_inbox")
            expect(linked.locator("#device-text-contact")).to_have_value(selected[0])
            extras = linked.locator("#device-text-choices input:checked")
            self.assertTrue({item.input_value() for item in extras.all()} == set(selected[1:]))
            expect(linked.locator("#device-text-router")).to_have_value("")
            expect(linked.locator("#device-text-pass")).to_have_value("")
            expect(linked.locator("#device-text-consent")).not_to_be_checked()
            linked.locator("#device-text-router").fill(spec)
            linked.locator("#device-text-pass").fill(linked_pass)
            linked.locator("#device-text-consent").check()
            linked.locator("#device-text-submit").click()
            rows = linked.locator("#device-text-messages article")
            expect(rows).to_have_count(4)
            self.assertTrue(set(rows.locator("code").all_text_contents()) == set(selected))
            owner.set_viewport_size({"width": 375, "height": 760})
            codes = linked.locator("#device-text-qrs")
            for index, row in enumerate(rows.all()):
                contact = row.locator("code").inner_text()
                if index == 0:
                    row.get_by_role("button", name="Show private request").click()
                else:
                    codes.get_by_role("button", name="Next contact").click()
                expect(codes.locator("code")).to_have_text(contact)
                expect(codes).to_contain_text(f"Request {index + 1} of 4")
                expect(codes.locator("canvas")).to_be_hidden()
                codes.locator("summary").click()
                expect(codes.locator("canvas")).to_be_visible()
                self.assertTrue(codes.evaluate("e => e.scrollWidth <= e.clientWidth"))
                if index == 0:
                    owner.locator("#link-roster").get_by_role("button", name="Manage device…").click()
                    setup = owner.locator("#link-device-setup")
                    setup.locator("summary").click()
                    setup.get_by_role("searchbox").fill(contact)
                    expect(setup.locator("option")).to_have_count(2)
                    setup.locator("select").select_option(contact)
                    expect(setup.locator("code")).to_have_text(contact)
                    self.assertTrue(setup.evaluate("e => e.scrollWidth <= e.clientWidth"))
                    setup.get_by_role("button", name="Review private request").click()
                    expect(owner.locator("#device-text-action")).to_have_value("approve_inbox")
                    expect(owner.locator("#device-text-select")).to_have_value(contact)
                    expect(owner.locator("#device-text-key")).to_have_value(key)
                    for field in ("pass", "router", "input"):
                        expect(owner.locator("#device-text-" + field)).to_have_value("")
                    expect(owner.locator("#device-text-consent")).not_to_be_checked()
                    owner.locator("#device-text-router").fill(spec)
                    owner.locator("#device-text-input").fill(handoff(linked))
                    owner.locator("#device-text-pass").fill(owner_pass)
                    owner.locator("#device-text-consent").check()
                    owner.locator("#device-text-submit").click()
                else:
                    submit(owner, "approve_inbox", owner_pass, contact, handoff(linked))
                accept_inbox(peers[contact], handoff(owner))
            owner.close()
            original.stop()
            for page in peers.values():
                send(page, "After the contact copy")
            submit(linked, "receive_inbox", linked_pass, selected[0], additional=tuple(selected[1:]))
            expect(linked.locator("#device-text-status")).to_contain_text("Checked 4 of 4", timeout=35000)
            unread = linked.locator("#link-saved-chats button")
            expect(unread).to_have_count(4)
            self.assertTrue({item.get_attribute("value") for item in unread.all()} == set(selected))

        def share_both():
            def review_shared_chats(expected):
                owner.locator("#link-roster").get_by_role("button", name="Manage device…").click()
                self.assertTrue(owner.locator("#link-revoke-id").inner_text() == key)
                owner.locator("#link-shared-chats").click()
                expect(owner.locator("#device-text-action")).to_have_value("review_device_history")
                expect(owner.locator("#device-text-select")).to_be_hidden()
                expect(owner.locator("#device-text-router")).to_be_hidden()
                self.assertTrue(owner.locator("#device-text-key").input_value() == key)
                expect(password).to_have_value("")
                expect(consent).not_to_be_checked()
                password.fill(owner_pass)
                consent.check()
                owner.locator("#device-text-submit").click()
                rows = owner.locator("#device-text-messages article")
                expect(rows).to_have_count(len(expected))
                self.assertTrue(set(rows.locator("code").all_text_contents()) == expected)
                return rows

            def review_device(contact, button, action):
                owner.locator("#device-text-action").select_option("review_history")
                owner.locator("#device-text-select").select_option(contact)
                expect(owner.locator("#device-text-key")).to_be_hidden()
                expect(owner.locator("#device-text-router")).to_be_hidden()
                password.fill(owner_pass)
                consent.check()
                owner.locator("#device-text-submit").click()
                row = owner.locator("#device-text-messages article")
                expect(row).to_have_count(1)
                self.assertTrue(row.locator("code").inner_text() == key)
                row.get_by_role("button", name=button, exact=True).click()
                expect(owner.locator("#device-text-action")).to_have_value(action)
                self.assertTrue(owner.locator("#device-text-key").input_value() == key)
                self.assertTrue(owner.locator("#device-text-select").input_value() == contact)
                expect(password).to_have_value("")
                expect(consent).not_to_be_checked()
                expect(owner.locator("#device-text-input")).to_have_value("")
                expect(owner.locator("#device-text-router")).to_have_value("")

            linked.set_viewport_size({"width": 375, "height": 760})
            linked.get_by_role("button", name="Set up shared history", exact=True).click()
            expect(linked.locator("#history-target-pass")).to_be_focused()
            expect(linked.locator("#history-target-pass")).to_have_value("")
            expect(linked.locator('button[value="history_shared_request"]')).to_be_visible()
            expect(linked.locator("#history-request-result")).to_be_hidden()
            linked.locator("#history-start-sharing > summary").click()
            # Populate the directory first. Neither conversation may contain
            # the real pre-link text until a separate sharing grant is accepted.
            linked.locator("#history-target-pass").fill(linked_pass)
            linked.locator('button[value="history_request"]').click()
            expect(linked.locator("#history-request-result")).to_be_visible()
            import_names(2)
            for contact in (peer_id, other_id):
                linked.locator("#history-saved").select_option(contact)
                linked.locator("#history-target-pass").fill(linked_pass)
                linked.locator('button[value="history_show"]').click()
                expect(linked.locator("#history-view code")).to_have_text(contact)
                expect(linked.locator("#history-view article")).to_have_count(0)
                expect(linked.locator("#history-sync")).to_be_hidden()
                expect(linked.locator("#history-group-sync")).to_be_hidden()
                expect(linked.locator("#history-inbox")).to_contain_text("Set up this inbox")
            linked.locator('#history-receive details:has(button[value="history_shared_request"]) > summary').click()
            linked.locator("#history-target-pass").fill(linked_pass)
            linked.locator('button[value="history_shared_request"]').click()
            expect(linked.locator("#history-request-result")).to_be_visible()
            request = linked.locator("#history-request-code").input_value()
            owner.locator("#device-text-title").click()
            password = owner.locator("#device-text-pass")
            consent = owner.locator("#device-text-consent")
            review_device(peer_id, "Set up sharing", "share_history")
            # Prepare the actual grant starting from the device instead.
            # No approval or previous form consent can carry over.
            review_shared_chats(set())
            new_chat = owner.locator("#device-text-messages select")
            expect(new_chat.locator("option")).to_have_count(3)
            new_chat.select_option(peer_id)
            expect(owner.locator("#device-text-messages code")).to_have_text(peer_id)
            owner.locator("#device-text-messages").get_by_role("button", name="Set up sharing").click()
            expect(owner.locator("#device-text-action")).to_have_value("share_history")
            self.assertEqual(owner.locator("#device-text-key").input_value(), key)
            self.assertEqual(owner.locator("#device-text-select").input_value(), peer_id)
            expect(password).to_have_value("")
            expect(consent).not_to_be_checked()
            owner.locator("#device-text-router").fill(spec)
            owner.locator("#device-text-input").fill(request)
            other = owner.locator("#device-text-choices input")
            expect(other).to_have_count(1)
            self.assertTrue(other.input_value() == other_id)
            expect(other).not_to_be_checked()
            password.fill(owner_pass)
            consent.check()
            other.check()
            expect(password).to_have_value("")
            expect(consent).not_to_be_checked()
            password.fill(owner_pass)
            consent.check()
            owner.locator("#device-text-submit").click()
            expect(owner.locator("#device-text-status")).to_contain_text("Sharing enabled for 2 conversations")
            linked.locator("#history-sealed").fill(handoff(owner))
            linked.locator("#history-target-pass").fill(linked_pass)
            linked.locator('button[value="history_import"]').click()
            expect(linked.locator("#history-target-status")).to_contain_text("Shared history configured for 2")
            group = linked.locator("#history-group-sync")
            expect(group).to_contain_text("Review sync for 2 chats")
            self.assertTrue(linked.locator("#link-new").evaluate("e => e.scrollWidth <= e.clientWidth"))
            for contact in (other_id, peer_id):
                linked.locator("#history-saved").select_option(contact)
                linked.locator("#history-target-pass").fill(linked_pass)
                linked.locator('button[value="history_show"]').click()
                expect(linked.locator("#history-view")).to_contain_text("Before linking")
                expect(linked.locator("#history-sync")).to_be_visible()
                expect(linked.locator("#history-inbox")).to_contain_text("Set up this inbox")
            def sync_pair():
                group.get_by_role("button", name="Review sync for 2 chats").click()
                expect(linked.locator("#device-text-action")).to_have_value("sync_history")
                expect(linked.locator("#device-text-contact")).to_have_value(peer_id)
                expect(linked.locator("#device-text-choices input:checked")).to_have_value(other_id)
                expect(linked.locator("#device-text-consent")).not_to_be_checked()
                expect(linked.locator("#device-text-pass")).to_have_value("")
                expect(linked.locator("#device-text-router")).to_have_value("")
                linked.locator("#device-text-router").fill(spec)
                linked.locator("#device-text-pass").fill(linked_pass)
                linked.locator("#device-text-consent").check()
                linked.locator("#device-text-submit").click()

            sync_pair()
            expect(linked.locator("#device-text-status")).to_contain_text("2 of 2 chats up to date", timeout=16000)
            submit(linked, "send_request_inbox", linked_pass, peer_id)
            expect(linked.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
            owner.locator("#device-text-action").select_option("review_inbox")
            for selected in (peer_id, other_id):
                owner.locator("#device-text-select").select_option(selected)
                expect(owner.locator("#device-text-messages")).to_be_empty()
                expect(consent).not_to_be_checked()
                owner.locator("#device-text-router").fill(spec)
                password.fill(owner_pass)
                consent.check()
                owner.locator("#device-text-submit").click()
                if selected == peer_id:
                    expect(owner.locator("#device-text-messages article")).to_have_count(1)
                else:
                    expect(owner.locator("#device-text-status")).to_contain_text("No current requests")
                    expect(owner.locator("#device-text-messages")).to_be_empty()
            review_device(peer_id, "Review withdrawal", "stop_history")

            # Switching from a prepared withdrawal to device review must
            # clear the previous contact, passphrase and consent.
            password.fill(owner_pass)
            consent.check()
            rows = review_shared_chats({peer_id, other_id})
            row = rows.filter(has=owner.locator("code", has_text=peer_id))
            row.get_by_role("button", name="Review withdrawal").click()
            expect(owner.locator("#device-text-action")).to_have_value("stop_history")
            self.assertTrue(owner.locator("#device-text-select").input_value() == peer_id)
            self.assertTrue(owner.locator("#device-text-key").input_value() == key)
            expect(password).to_have_value("")
            expect(consent).not_to_be_checked()
            password.fill(owner_pass)
            consent.check()
            owner.locator("#device-text-submit").click()
            expect(owner.locator("#device-text-others")).to_be_hidden()
            expect(owner.locator("#device-text-status")).to_contain_text("Stopped sharing history")
            review_shared_chats({other_id})
            available = owner.locator("#device-text-messages select option")
            expect(available).to_have_count(2)
            self.assertEqual(available.nth(1).get_attribute("value"), peer_id)
            owner.locator("#modal-vault [data-close-modal]").click()
            owner.locator("#contacts-list").get_by_text("sailor", exact=True).click()
            send(owner, "Still sharing the second chat")
            owner.locator("#contacts-list").get_by_text("diver", exact=True).click()
            send(owner, "After withdrawal")
            status = linked.locator("#device-text-status")
            view = linked.locator("#device-text-messages")
            linked.locator("#history-target > summary").click()
            linked.locator("#history-saved").select_option(peer_id)
            linked.locator("#history-target-pass").fill(linked_pass)
            linked.locator('button[value="history_show"]').click()
            sync_pair()
            expect(status).to_contain_text("1 of 2 chats up to date", timeout=16000)
            results = view.locator("article")
            expect(results).to_have_count(2)
            expect(results.nth(0)).to_contain_text("No history update")
            expect(results.nth(1)).to_contain_text("History is up to date")
            expect(view).not_to_contain_text("After withdrawal")
            expect(view).not_to_contain_text("Still sharing the second chat")
            results.nth(1).get_by_role("button", name="Read saved copy").click()
            expect(linked.locator("#history-saved")).to_have_value(other_id)
            for selected in (other_id, peer_id):
                linked.locator("#history-saved").select_option(selected)
                linked.locator("#history-target-pass").fill(linked_pass)
                linked.locator('button[value="history_show"]').click()
                saved = linked.locator("#history-view")
                expect(saved.locator("code")).to_have_text(selected)
                expect(saved.get_by_text("Still sharing the second chat", exact=True)).to_have_count(int(selected == other_id))
                expect(saved).not_to_contain_text("After withdrawal")

            # The second chat is still shared. A full device withdrawal on
            # that route locks the whole profile, even in a mixed batch.
            open_links(owner)
            owner.locator("#link-roster button").click()
            owner.locator("#link-revoke-password").fill(owner_pass)
            owner.locator("#link-revoke-submit").click()
            expect(owner.locator("#link-owner-status")).to_contain_text("Revoked on this account")
            linked.locator("#device-text-title").click()
            submit(linked, "sync_history", linked_pass, other_id, additional=peer_id)
            notice = linked.locator("#link-new-status")
            expect(notice).to_contain_text("Account link revoked by the original device", timeout=16000)
            expect(linked.locator("#history-view")).to_be_empty()
            expect(linked.locator("#history-saved option")).to_have_count(0)
            expect(linked.locator("#device-text")).to_be_hidden()
            expect(linked.locator("#device-text-router")).to_have_value("")
            expect(view).to_be_empty()
            linked.locator("#link-password").fill(linked_pass)
            linked.locator("#link-resume").click()
            expect(notice).to_contain_text("cannot be approved again")
            expect(linked.locator("#history-target")).to_be_hidden()
            expect(linked.locator("#device-text")).to_be_hidden()
            # Local cleanup remains optional after the automatic lock.
            linked.locator("#link-notice").fill(owner.locator("#link-approval-code").input_value())
            linked.locator("#link-apply-password").fill(linked_pass)
            linked.locator("#link-apply button").click()
            expect(linked.locator("#link-apply")).to_be_hidden()
            expect(notice).to_contain_text("Account link revoked")

        def review_destinations(page):
            open_links(page)
            if not page.locator("#device-text[open]").count():
                page.locator("#device-text-title").click()
            page.locator("#device-text-action").select_option("review_destinations_inbox")
            page.locator("#device-text-select").select_option(owner_id)
            for field in ("key", "router", "duration", "input"):
                expect(page.locator("#device-text-" + field)).to_be_hidden()
            page.locator("#device-text-pass").fill(peer_pass)
            page.locator("#device-text-consent").check()
            page.locator("#device-text-submit").click()
            expect(page.locator("#device-text-pass")).to_have_value("")
            expect(page.locator("#device-text-consent")).not_to_be_checked()
            return page.locator("#device-text-messages article")

        def stop_destination(sender):
            destination = review_destinations(sender)
            expect(destination).to_contain_text("No pending texts")
            destination.get_by_role("button", name="Review stop").click()
            self.assertTrue(destination.locator("code").inner_text() == key)
            expect(sender.locator("#device-text-pass")).to_have_value("")
            expect(sender.locator("#device-text-consent")).not_to_be_checked()
            expect(sender.locator("#device-text-submit")).to_have_text("Stop delivery to this device")
            sender.locator("#device-text-pass").fill(peer_pass)
            sender.locator("#device-text-consent").check()
            sender.locator("#device-text-submit").click()
            expect(sender.locator("#device-text-status")).to_contain_text("Delivery stopped")
            return handoff(sender)

        def check_both(contacts):
            linked.set_viewport_size({"width": 375, "height": 760})
            # The linked vault starts empty. Review the whole list locally,
            # then use each resulting code only for its matching contact.
            linked.locator("#link-first-share").get_by_text("Set up new messages only", exact=True).click()
            picker = linked.locator("#device-text-entered-ids")
            picker.get_by_text("Enter several contact IDs", exact=True).click()
            ids = [contact for _, contact, _ in contacts]
            picker.locator("textarea").fill("\n".join(ids))
            picker.get_by_text("Review contact IDs", exact=True).click()
            boxes = picker.locator('input[type="checkbox"]')
            expect(boxes).to_have_count(len(ids))
            expect(picker.locator("input:checked")).to_have_count(0)
            self.assertTrue([box.input_value() for box in boxes.all()] == ids)
            for box in boxes.all():
                box.check()
            picker.get_by_text("Review 2 inboxes", exact=True).click()
            expect(linked.locator("#device-text-router")).to_have_value("")
            expect(linked.locator("#device-text-pass")).to_have_value("")
            expect(linked.locator("#device-text-consent")).not_to_be_checked()
            linked.locator("#device-text-router").fill(spec)
            linked.locator("#device-text-pass").fill(linked_pass)
            linked.locator("#device-text-consent").check()
            linked.locator("#device-text-submit").click()
            requests = linked.locator("#device-text-messages article")
            expect(requests).to_have_count(len(ids))
            self.assertTrue(requests.locator("code").all_text_contents() == ids)
            owner.locator("#device-text-title").click()
            for index, (page, contact, _) in enumerate(contacts):
                if index:
                    linked.locator("#device-text-qrs").get_by_text("Next contact", exact=True).click()
                else:
                    requests.first.get_by_text("Show private request", exact=True).click()
                self.assertTrue(linked.locator("#device-text-qrs code").inner_text() == contact)
                submit(owner, "approve_inbox", owner_pass, contact, handoff(linked))
                accept_inbox(page, handoff(owner))
            owner.close()
            original.stop()
            for page, _, message in contacts:
                send(page, message)

            # Reviewing a pending destination must not consume the copy or
            # reveal its contents. The normal check below still receives it.
            sender = contacts[0][0]
            destination = review_destinations(sender)
            expect(destination).to_have_count(1)
            self.assertTrue(destination.locator("code").inner_text() == key)
            # Preparation can race the review. The pending copy must appear
            # in exactly one category without implying network delivery.
            expect(destination).to_contain_text(re.compile(r"1 text pending · (?:1 prepared · 0 waiting|0 prepared · 1 waiting)"))
            expect(destination).not_to_contain_text(contacts[0][2])
            sender.locator("#modal-vault [data-close-modal]").click()

            # Before the first delivery, neither local conversation exists.
            # The saved requests must still be selectable after locking.
            linked.locator("#link-new > summary").click()
            expect(linked.locator("#device-text-saved option")).to_have_count(0)
            linked.locator("#link-new > summary").click()
            linked.locator("#link-password").fill(linked_pass)
            linked.locator("#link-resume").click()
            expect(linked.locator("#link-new-status")).to_contain_text("Account link confirmed")
            linked.locator("#device-text-title").click()
            linked.locator("#device-text-action").select_option("check_inbox")
            linked.locator("#device-text-saved").select_option(contacts[0][1])
            self.assertTrue(linked.locator("#device-text-contact").input_value() == contacts[0][1])
            linked.locator("#device-text-router").fill(spec)
            other = linked.locator("#device-text-choices input")
            self.assertTrue(other.input_value() == contacts[1][1])
            self.assertTrue(linked.locator("#link-new").evaluate("e => e.scrollWidth <= e.clientWidth"))
            password = linked.locator("#device-text-pass")
            consent = linked.locator("#device-text-consent")
            password.fill(linked_pass)
            consent.check()
            other.check()
            expect(password).to_have_value("")
            expect(consent).not_to_be_checked()
            linked.locator("#device-text-sync").check()
            remember = linked.locator("#device-text-remember")
            expect(remember).not_to_be_checked()
            remember.check()
            password.fill(linked_pass)
            consent.check()
            linked.locator("#device-text-submit").click()
            expect(linked.locator("#device-text-status")).to_contain_text("Checked 2 of 2", timeout=16000)
            rows = linked.locator("#device-text-messages article")
            expect(rows).to_have_count(2)
            self.assertTrue(linked.locator("#link-new").evaluate("e => e.scrollWidth <= e.clientWidth"))
            for index, (_, contact, message) in enumerate(contacts):
                row = rows.nth(index)
                self.assertTrue(row.locator("code").inner_text() == contact)
                expect(row).to_contain_text("New texts received")
                expect(row).to_contain_text("No history shared")
                expect(row).to_contain_text("Router saved on this device")
                expect(row).not_to_contain_text(message)
            rows.nth(1).get_by_text("Read saved copy").click()
            expect(linked.locator("#history-target-pass")).to_have_value("")
            for index in (1, 0):
                if not index:
                    linked.locator("#history-saved").select_option(contacts[index][1])
                self.assertTrue(linked.locator("#history-saved").input_value() == contacts[index][1])
                expect(linked.locator("#history-view")).to_be_empty()
                linked.locator("#history-target-pass").fill(linked_pass)
                linked.locator('button[value="history_show"]').click()
                view = linked.locator("#history-view")
                expect(view.get_by_text(contacts[index][2], exact=True)).to_have_count(1)
                expect(view).not_to_contain_text(contacts[1 - index][2])
                expect(linked.locator("#history-inbox")).to_contain_text("Reply from this device")
            # A stale draft for a different contact must never cross into this reply.
            linked.locator("#device-text-title").click()
            linked.locator("#device-text-action").select_option("reply_inbox")
            linked.locator("#device-text-saved").select_option(contacts[1][1])
            linked.locator("#device-text-router").fill(spec)
            linked.locator("#device-text-input").fill("Unsent draft")
            linked.locator("#device-text-pass").fill(linked_pass)
            linked.locator("#device-text-consent").check()
            choose_from_chat("Reply from this device", "reply_inbox", contacts[0][1])
            linked.locator("#device-text-router").fill(spec)
            linked.locator("#device-text-input").fill("Reply to the first contact")
            thread = linked.locator("#device-text-thread")
            expect(thread).to_be_visible()
            expect(thread).to_contain_text("Saved page 1")
            expect(thread.get_by_text(contacts[0][2], exact=True)).to_have_count(1)
            expect(thread).not_to_contain_text(contacts[1][2])
            linked.locator("#device-text-pass").fill(linked_pass)
            linked.locator("#device-text-consent").check()
            linked.locator("#device-text-submit").click()
            expect(linked.locator("#device-text-status")).to_contain_text("Reply delivered", timeout=16000)
            expect(thread).to_be_hidden()
            expect(contacts[0][0].locator("#message-timeline").get_by_text("Reply to the first contact", exact=True)).to_have_count(1)
            expect(contacts[1][0].locator("#message-timeline")).not_to_contain_text("Reply to the first contact")

            linked.locator("#link-new > summary").click()
            expect(linked.locator("#history-saved option")).to_have_count(0)
            linked.locator("#link-new > summary").click()
            linked.locator("#link-password").fill(linked_pass)
            linked.locator("#link-resume").click()
            linked.locator("#history-target > summary").click()
            expect(linked.locator("#history-saved option")).to_have_count(2)
            expect(linked.locator("#history-view")).to_be_empty()
            linked.locator("#device-text-title").click()
            linked.locator("#device-text-action").select_option("check_inbox")
            linked.locator("#device-text-saved").select_option(contacts[1][1])
            other.check()
            password.fill(linked_pass)
            consent.check()
            linked.locator("#device-text-use-router").click()
            self.assertTrue(linked.locator("#device-text-router").input_value() == spec)
            expect(password).to_have_value("")
            expect(consent).not_to_be_checked()
            expect(remember).not_to_be_checked()
            expect(linked.locator("#device-text-messages")).to_be_empty()
            other.uncheck()
            expect(linked.locator("#device-text-router")).to_have_value("")

            # Reopen directly into a review of both saved inboxes. No network
            # check, history sync or pending retry is authorized by selection.
            linked.locator("#link-new > summary").click()
            expect(linked.locator("#link-inbox-groups")).to_be_empty()
            linked.locator("#link-new > summary").click()
            linked.locator("#link-password").fill(linked_pass)
            linked.locator("#link-resume").click()
            saved_group = linked.locator("#link-saved-inboxes")
            expect(saved_group).to_be_visible()
            self.assertTrue(spec not in saved_group.inner_text())
            saved_group.get_by_role("button", name="Review 2 inboxes").click()
            expect(linked.locator("#device-text-action")).to_have_value("check_inbox")
            expect(other).to_be_checked()
            self.assertTrue({linked.locator("#device-text-contact").input_value(), other.input_value()}
                            == {item[1] for item in contacts})
            self.assertTrue(linked.locator("#device-text-router").input_value() == spec)
            expect(password).to_have_value("")
            expect(consent).not_to_be_checked()
            expect(remember).not_to_be_checked()
            expect(linked.locator("#device-text-sync")).not_to_be_checked()
            expect(linked.locator("#device-text-messages")).to_be_empty()
            self.assertTrue(linked.locator("#link-new").evaluate("e => e.scrollWidth <= e.clientWidth"))

            stop_destination(sender)
            sender.close()
            contact_process.stop()
            sender = reopen_contact()
            review_destinations(sender)
            expect(sender.locator("#device-text-status")).to_contain_text("No active linked devices")
            sender.locator("#modal-vault [data-close-modal]").click()
            send(sender, "Regular conversation only")
            send(contacts[1][0], "Still linked")
            password.fill(linked_pass)
            consent.check()
            linked.locator("#device-text-submit").click()
            expect(linked.locator("#device-text-status")).to_contain_text("Checked 2 of 2", timeout=16000)
            expect(rows).to_have_count(2)
            for page, contact, _ in contacts:
                row = rows.filter(has=linked.locator("code", has_text=contact))
                expect(row).to_contain_text("No new texts" if page is contacts[0][0] else "New texts received")
            _, restored = reopen_original()
            expect(restored.locator("#message-timeline").get_by_text(
                "Regular conversation only", exact=True)).to_have_count(1, timeout=20000)

        owner_pass = "original account fixture"
        peer_pass = "verified contact fixture"
        linked_pass = "linked desktop fixture"
        opts = {"executable_path": path} if (path := locate_chromium_executable()) else {}
        with sync_playwright() as pw:
            browser = pw.chromium.launch(**opts)
            if phone_owner_inbox:
                # Keep the original vault exclusively on Android. Establish a
                # verified DM before authorizing any linked delivery.
                owner_phone = phone
                android_pair = linked_phone is not None or bool(phone.linked_user)

                def change_role(*, linked):
                    nonlocal phone
                    # Stop the old app and release its ADB routes before the
                    # other app starts. Never move a vault between devices.
                    phone.stop_for_restart()
                    if linked_phone is not None:
                        phone = linked_phone if linked else owner_phone
                    else:
                        phone.switch_user(phone.linked_user if linked else "0")
                    phone.start(spec)

                if linked_phone is not None:
                    phone = linked_phone
                elif phone.linked_user:
                    phone.switch_user(phone.linked_user)
                phone.start(spec)
                if android_pair:
                    enrollment = phone.step("request", secondary=True)
                    change_role(linked=False)
                contact_process, peer = launch("contact")
                peer_id = create(peer, "diver", peer_pass)
                phone.step("ownersetup")
                phone.restart()

                def verify_android_contact(page, contact_id, alias, connect):
                    invite = api(page, "invites/create", {})["invite_code"]
                    phone.step("ownercontact" if connect else "ownerinvite",
                               invite=invite, peer=contact_id, alias=alias)
                    page.locator("#contacts-list button.nav-item").click()
                    page.locator("#btn-verify-contact").click()
                    expect(page.locator("#modal-verify")).to_be_visible()
                    safety = page.locator("#verify-local-code").input_value()
                    self.assertEqual(len(re.sub(r"\D", "", safety)), 60)
                    phone.step("ownerverify", safety=safety, peer=contact_id)
                    page.locator("#verify-safety-input").fill(safety)
                    page.locator('#verify-contact-form button[type="submit"]').click()
                    expect(page.locator("#btn-verify-contact")).to_have_text("✓ Verified")
                    phone.step("ownerfirst")

                other_id = None
                unselected = []
                if share_multiple:
                    _, second = launch("second")
                    other_id = create(second, "sailor", peer_pass)
                    verify_android_contact(second, other_id, "sailor", True)
                    send(second, "Other chat before linking")
                    phone.step("ownerother")
                    if android_pair and choose_inboxes:
                        for alias in ("shore", "coral", "marlin"):
                            _, page = launch(alias)
                            contact_id = create(page, alias, peer_pass)
                            verify_android_contact(page, contact_id, alias, False)
                            unselected.append((page, contact_id))
                verify_android_contact(peer, peer_id, "diver", not share_multiple)
                timeline = peer.locator("#message-timeline")
                expect(timeline.get_by_text("Started on Android", exact=True)).to_have_count(1)
                send(peer, "Before linking")
                if android_pair:
                    # Only public IDs and user-transferable codes cross between apps.
                    linked = None  # No linked desktop for the contact form.
                    key = enrollment["key"]
                    copied = [peer_id, other_id, *(cid for _, cid in unselected)] if choose_inboxes else None
                    grant = phone.step("ownerpair", key=key, request=enrollment["code"], copied=copied,
                                       issued_by=int(time.time()))
                    owner_id = grant["account"]
                    contact, = api(peer, "contacts")["contacts"]
                    self.assertTrue(owner_id and owner_id == contact["contact_id"])
                    lab_pair = new_messages_only and bool(phone.lab_router)
                    extra = other_id if private_group else None
                    identity = dict(secondary=True, key=key, peer=peer_id, account=owner_id, copied=copied,
                                    searchPrivate=search_private,
                                    newOnly=new_messages_only and not private_group, labPair=lab_pair,
                                    byId=new_messages_only and private_group)

                    add_later = new_messages_only and share_multiple and not private_group
                    two_inboxes = private_group or add_later

                    def choose_router(step, handoff, profile):
                        if lab_pair:
                            self.assertNotIn("routerImage", handoff)
                            return phone.step(step, other=extra, **profile)
                        return phone.step(step, qr=handoff["routerImage"], other=extra, **profile)

                    if new_messages_only:
                        if private_group and not group_qr:
                            other_invitation = phone.step("ownernew", initial=True, key=key, peer=other_id, labPair=lab_pair)
                        invitation = phone.step("ownernew", initial=True, key=key, peer=peer_id, labPair=lab_pair,
                                                nextContact=private_group and not group_qr,
                                                groupPeer=other_id if group_qr else None)
                    change_role(linked=True)
                    phone.step("pendinglink", code=enrollment["code"], **identity)
                    update = phone.step("confirm", approval=grant["proof"], prepareCopy=private_group,
                                        inboxes_only=new_messages_only, **identity)
                    if new_messages_only:
                        self.assertNotIn("code", update)
                        if private_group and not group_qr:
                            phone.step("paircontact", qr=other_invitation["contactImage"], collect=True,
                                       expected="WBG-INBOX-CONTACT-1:" + other_id, **dict(identity, peer=other_id))
                        # The picker follows address book order. Verify both
                        # IDs independently, then decode the QR in that order.
                        if group_qr:
                            picked = invitation["contactIds"]
                            if len(picked) != 2 or set(picked) != {peer_id, other_id}:
                                raise RuntimeError("Unexpected contact selection")
                            expected = "WBG-INBOX-CONTACTS-1:" + ",".join(picked)
                        else:
                            expected = "WBG-INBOX-CONTACT-1:" + peer_id
                        phone.step("paircontact", qr=invitation["contactImage"],
                                   expected=expected, **(dict(identity, peer=picked[0]) if group_qr else identity))
                    else:
                        change_role(linked=False)
                        phone.step("ownerreopen")
                        if private_group:
                            # After reopening, recover the router independently of a copy.
                            mesh = phone.step("ownermesh")
                            phone.step("ownerrouter", qr=mesh["routerImage"], expected=spec)
                        # For mixed setup only the first name crosses in the
                        # encrypted copy. Enter the second public ID after restart.
                        copy_other = None if search_private else other_id
                        phone.step("ownercopy", key=key, peer=peer_id, other=other_id, copied=copied,
                                   copyOne=search_private)
                        invitation = phone.step("ownerupdate", key=key, peer=peer_id, other=copy_other,
                                                copied=copied, transfer=True, qr=update["image"], expected=update["code"])
                        change_role(linked=True)
                        phone.step("pairupdate", request=update["code"], **identity)
                        phone.step("paircopy", qr=invitation["images"], copy=invitation["copy"], other=copy_other,
                                   group=private_group, **identity)
                        if private_group:
                            phone.step("pairform", other=copy_other, group=True, reviewOnly=True, **identity)
                            phone.restart()
                            phone.step("pairselect", other=extra, **identity)
                    if group_qr:
                        phone.step("pairform", other=picked[1], group=True, **dict(identity, peer=picked[0]))
                    else:
                        phone.step("pairform", other=extra if new_messages_only else other_id, group=private_group, **identity)
                    inbox = choose_router("pairrequest", invitation, identity)
                    if private_group:
                        phone.restart()
                        if group_qr:
                            phone.step("pairrescan", **identity)
                            phone.step("pairrecover", other=extra, qr=invitation["contactImage"],
                                       expected=expected, **identity)
                        else:
                            phone.step("pairrecover", other=extra, **identity)
                        inbox = choose_router("pairrequest", invitation if new_messages_only else mesh,
                                              dict(identity, recovered=True))

                    search_qr = group_qr and not private_renewal and not phone.background_inbox

                    def approve_and_receive(request, profile, page, message):
                        contact_id = profile["peer"]
                        self.assertEqual(len(set(request["images"])), 4)
                        if private_group:
                            self.assertEqual(len(set(request["nextImages"])), 4)
                            self.assertTrue(request["nextCode"] != request["code"])
                        change_role(linked=False)
                        phone.step("ownerreopen")
                        phone.step("ownermanager", key=key)
                        first_id = other_id if group_qr else contact_id
                        second_id = contact_id if group_qr else other_id
                        phone.step("ownernew" if new_messages_only else "ownerinbox",
                                   key=key, peer=first_id, other=None if new_messages_only else other_id,
                                   groupPeer=second_id if group_qr else None,
                                   copied=copied, scan=True, routed=True, labPair=lab_pair, issued_by=int(time.time()))
                        approval = phone.step("ownerinboxqr", key=key, peer=first_id, routed=True, pairedProfiles=True,
                                              qr=request["nextImages" if group_qr else "images"],
                                              expected=request["nextCode" if group_qr else "code"], labPair=lab_pair)
                        if private_group:
                            phone.step("ownernext", key=key, peer=second_id, groupQr=group_qr)
                            if group_qr:
                                # Back out of the shortcut. A fresh review of
                                # both chats must keep the first approval out.
                                phone.step("ownernew", key=key, peer=second_id, groupPeer=first_id,
                                           mixed=True, labPair=lab_pair, issued_by=int(time.time()))
                            phone.step("ownerinboxqr", key=key, peer=second_id, routed=True,
                                       qr=request["images" if group_qr else "nextImages"],
                                       expected=request["code" if group_qr else "nextCode"])
                        reviewed = phone.step("ownerreview", key=key, peer=peer_id,
                                              other=other_id if profile.get("second") else extra, searchQr=search_qr)
                        change_role(linked=True)
                        phone.step("pairresume", other=extra, **profile)
                        accept_inbox(page, None)
                        send(page, message)
                        choose_router("pairreceive", approval, dict(profile, keepUnread=add_later))
                        return reviewed

                    reviewed = approve_and_receive(inbox, identity, peer, "While Android was stopped")
                    if add_later:
                        # Only the first inbox was authorized. Start from its saved
                        # directory, with no contact copy or new device link.
                        expect(review_destinations(second)).to_have_count(0)
                        expect(second.locator("#device-text-status")).to_contain_text("No active linked devices")
                        second.locator("#modal-vault [data-close-modal]").click()
                        phone.restart()
                        another = dict(identity, peer=other_id, first=peer_id, second=True)
                        phone.step("pairadd", **another)
                        phone.step("pairform", **another)
                        next_inbox = choose_router("pairrequest", invitation, another)
                        self.assertTrue(next_inbox["code"] != inbox["code"])
                        approve_and_receive(next_inbox, another, second, "Second chat while offline")
                        phone.restart()
                        phone.step("pairunread", other=other_id, **identity)
                    if private_group:
                        # Recover the pending chat via the confirmed inbox's
                        # saved router. No new invitation crosses profiles.
                        phone.restart()
                        phone.step("pairreuse", other=extra, schedule=phone.background_inbox, **identity)
                        accept_inbox(second, None)
                        if phone.background_inbox:
                            # Close the linked app before sending. Only the background
                            # worker can collect a copy while both profiles are locked.
                            phone.step("pairready", other=extra, schedule=True, **identity)
                            send(second, "Second chat while offline")

                            def review_setup_receipt(returned):
                                destination = review_destinations(second)
                                expect(destination).to_have_count(1)
                                self.assertTrue(destination.locator("code").inner_text() == key)
                                expect(destination).to_contain_text(
                                    "No pending texts" if returned else re.compile(r"[1-9]\d* texts? pending"))
                                second.locator("#modal-vault [data-close-modal]").click()

                            phone.reopen_sealed_copy(key, owner_id, other_id, review_receipts=review_setup_receipt)
                        elif search_qr:
                            # No copied contact, history or incoming text can supply this name.
                            phone.step("pairready", other=extra, nameInbox=True, **identity)
                            send(second, "Second chat while offline")
                        else:
                            send(second, "Second chat while offline")
                            phone.step("pairready", other=extra, **identity)
                    if private_renewal:
                        phone.restart()
                        if recover_renewals:
                            held = phone.step("pairrenew", other=other_id, holdCodes=True, **identity)
                            self.assertFalse(set(held).intersection({"code", "nextCode", "images", "nextImages"}))
                            phone.restart()
                        renewal = phone.step("pairrenew", other=other_id, recoverRenewals=recover_renewals, **identity)
                        self.assertTrue(renewal["code"] != renewal["nextCode"])
                        for field in ("images", "nextImages"):
                            self.assertEqual(len(set(renewal[field])), 4)
                        change_role(linked=False)
                        for target, frame, code in [(other_id, "nextImages", "nextCode"), (peer_id, "images", "code")]:
                            if target == peer_id:
                                phone.restart()
                            phone.step("ownerreopen")
                            phone.step("ownermanager", key=key)
                            phone.step("ownerinbox", key=key, peer=target, privateRenewal=True, issued_by=int(time.time()))
                            phone.step("ownerinboxqr", key=key, peer=target, routed=True,
                                       qr=renewal[frame], expected=renewal[code])
                        # Stop the owner before either contact accepts. The linked
                        # phone gets no fallback code or confirmation from the driver.
                        change_role(linked=True)
                        for page, message in [(peer, "After renewal"), (second, "Second inbox renewed")]:
                            print("Checking first_renewal_contact" if page is peer else "Checking second_renewal_contact",
                                  flush=True)
                            open_links(page)
                            if not page.locator("#device-text[open]").count():
                                page.locator("#device-text-title").click()
                            review_received(page, peer_pass, owner_id, "accept_received_inbox", "one_day")
                            expect(page.locator("#device-text-status")).to_contain_text("Renewal accepted")
                            page.locator("#modal-vault [data-close-modal]").click()
                            send(page, message)
                        phone.step("fetch_group", other=other_id, **identity)
                        identity["privateRenewal"] = True
                    phone.restart()
                    if search_qr:
                        ids = reviewed["contactIds"]
                        if len(ids) != 2 or set(ids) != {peer_id, other_id}:
                            raise RuntimeError("Unexpected approved chat selection")
                        phone.step("pairfind", **identity)
                        phone.step("pairfound", other=other_id, qr=reviewed["contactImage"], contactIds=ids,
                                   expected="WBG-FIND-CONTACTS-1:" + ",".join(ids), **identity)
                    phone.step("pairreply", fromSearch=search_qr, **identity)
                    expect(timeline.get_by_text("Reply from linked Android", exact=True)).to_have_count(1)
                    if two_inboxes:
                        phone.restart()
                        phone.step("pairreply", **{**identity, "peer":other_id, "second":True})
                        other_timeline = second.locator("#message-timeline")
                        expect(other_timeline.get_by_text("Second Android reply", exact=True)).to_have_count(1)
                        expect(other_timeline.get_by_text("Reply from linked Android", exact=True)).to_have_count(0)
                        expect(timeline.get_by_text("Second Android reply", exact=True)).to_have_count(0)
                        destinations = review_destinations(second)
                        expect(destinations).to_have_count(1)
                        self.assertTrue(destinations.locator("code").inner_text() == key)
                        second.locator("#modal-vault [data-close-modal]").click()
                        for page, _ in unselected:
                            expect(review_destinations(page)).to_have_count(0)
                            expect(page.locator("#device-text-status")).to_contain_text("No active linked devices")
                            page.locator("#modal-vault [data-close-modal]").click()
                    elif share_multiple:
                        expect(review_destinations(second)).to_have_count(0)
                        expect(second.locator("#device-text-status")).to_contain_text("No active linked devices")
                        second.locator("#modal-vault [data-close-modal]").click()
                    change_role(linked=False)
                    phone.step("ownerreopen")
                    if two_inboxes:
                        phone.step("ownercatchup", pairedProfiles=True, second=True, privateRenewal=private_renewal)
                    phone.step("ownercatchup", pairedProfiles=True, privateRenewal=private_renewal)
                    expect(timeline.get_by_text("Back on Android", exact=True)).to_have_count(1, timeout=20000)
                    phone.step("ownerdone", key=key, peer=peer_id, privateRenewal=private_renewal)
                    destination = review_destinations(peer)
                    expect(destination).to_have_count(1)
                    self.assertTrue(destination.locator("code").inner_text() == key)
                    peer.locator("#modal-vault [data-close-modal]").click()
                    phone.step("ownerwithdraw", key=key, pairedProfiles=True)
                    expect(review_destinations(peer)).to_have_count(0)
                    expect(peer.locator("#device-text-status")).to_contain_text("No active linked devices")
                    if two_inboxes:
                        expect(review_destinations(second)).to_have_count(0)
                        expect(second.locator("#device-text-status")).to_contain_text("No active linked devices")
                    browser.close()
                    return
                linked_process, linked = launch("linked")
                key, request = request_linux_link(linked)
                grant = phone.step("ownerpair", key=key, request=request, issued_by=int(time.time()))
                owner_id = grant["account"]
                contact, = api(peer, "contacts")["contacts"]
                self.assertTrue(owner_id and owner_id == contact["contact_id"])
                linked.locator("#link-proof").fill(grant["proof"])
                linked.locator("#link-original-id").fill(owner_id)
                linked.locator("#link-finish-password").fill(linked_pass)
                if routed_request:
                    linked.locator("#link-sync-options > summary").click()
                    linked.locator("#link-finish-group" if share_multiple else "#link-finish-single").click()
                else:
                    linked.locator("#link-finish-only").click()
                expect(linked.locator("#link-new-status")).to_contain_text("Account link confirmed")
                self.assertFalse((self.temp_dir / "linked" / "vault.db").exists())
                if routed_request:
                    expect(linked.locator("#history-request-result")).to_be_visible()
                    request = linked.locator("#history-request-code").input_value()
                    copy = phone.step("ownershare", key=key, peer=peer_id, other=other_id,
                                      issued_by=int(time.time()), scan=phone.camera,
                                      request="" if phone.camera else request)
                    if phone.camera:
                        canvas = linked.locator("#history-qr")
                        expect(canvas).to_be_visible()
                        copy = phone.step("ownerhistoryqr", key=key, peer=peer_id, other=other_id,
                                          qr=canvas.evaluate("e => e.toDataURL().split(',')[1]"), expected=request)
                    linked.locator("#history-sealed").fill(copy["copy"])
                    linked.locator("#history-target-pass").fill(linked_pass)
                    linked.locator('button[value="history_import"]').click()
                    expect(linked.locator("#history-target-status")).to_contain_text("Shared history configured")
                    if share_multiple:
                        expect(linked.locator("#history-target-status")).to_contain_text("configured for 2")
                        for selected, included, excluded in (
                            (other_id, "Other chat before linking", "Before linking"),
                            (peer_id, "Before linking", "Other chat before linking"),
                        ):
                            linked.locator("#history-saved").select_option(selected)
                            linked.locator("#history-target-pass").fill(linked_pass)
                            linked.locator('button[value="history_show"]').click()
                            view = linked.locator("#history-view")
                            expect(view.get_by_text(included, exact=True)).to_have_count(1)
                            expect(view.get_by_text(excluded, exact=True)).to_have_count(0)
                    for text in ("Started on Android", "Before linking"):
                        expect(linked.locator("#history-view").get_by_text(text, exact=True)).to_have_count(1)
                    choose_from_chat("Set up this inbox", "send_request_inbox", peer_id)
                else:
                    linked.locator("#device-text-title").click()
                if routed_request:
                    # Stage each signed request locally before sending it over
                    # the shared route. Never read the private handoff codes.
                    for selected in ((other_id, peer_id) if share_multiple else (peer_id,)):
                        submit(linked, "request_inbox", linked_pass, selected)
                        expect(linked.locator("#device-text-output")).to_be_visible()
                        phone.step("ownerclock", issued_by=int(time.time()))
                        submit(linked, "send_request_inbox", linked_pass, selected)
                        expect(linked.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
                    approval = phone.step("ownerforward", key=key, peer=peer_id, other=other_id)
                else:
                    submit(linked, "request_inbox", linked_pass, peer_id)
                    request = handoff(linked)
                    approval = phone.step("ownerinbox", key=key, peer=peer_id, scan=phone.camera,
                                          request="" if phone.camera else request, issued_by=int(time.time()),
                                          routed=routed_approval)
                    if phone.camera:
                        frames = transfer_images(linked.locator("#device-text-qrs"), 4, "Scan inbox request")
                        approval = phone.step("ownerinboxqr", key=key, peer=peer_id, qr=frames,
                                              expected=request, routed=routed_approval)
                # Reopen the recorded approval after the result was closed.
                # Transfer the original private request again, never the grant.
                phone.step("ownerreview", key=key, peer=peer_id,
                           retryRequest=request if routed_approval and not routed_request and not phone.camera else "")
                # Stop the original before acceptance on both direct and
                # forwarded routes. Only the loopback run has a TCP mapping.
                stopped = phone.stop_for_restart()
                print("Checking contact acceptance with Android stopped", flush=True)
                if routed_approval:
                    self.assertNotIn("approval", approval)
                accept_inbox(peer, None if routed_approval else approval["approval"])
                send(peer, "While Android was stopped")
                print("Checking Linux receive and reply", flush=True)
                submit(linked, "receive_inbox", linked_pass, peer_id)
                messages = linked.locator("#device-text-messages")
                expect(messages.get_by_text("While Android was stopped", exact=True)).to_have_count(1, timeout=16000)
                if not routed_request:
                    expect(messages).not_to_contain_text("Before linking")
                    expect(messages).not_to_contain_text("Started on Android")
                submit(linked, "reply_inbox", linked_pass, peer_id, "Reply from Linux")
                expect(linked.locator("#device-text-status")).to_contain_text("Reply delivered", timeout=16000)
                for thread in (messages, peer.locator("#message-timeline")):
                    expect(thread.get_by_text("Reply from Linux", exact=True)).to_have_count(1)
                phone.resume_after_stop(stopped)
                phone.step("ownerreopen")
                phone.step("ownercatchup")
                print("Checking Android follow-up", flush=True)
                expect(timeline.get_by_text("Back on Android", exact=True)).to_have_count(1, timeout=20000)
                phone.step("ownerdone", key=key, peer=peer_id, shared=routed_request)
                if routed_request:
                    print("Checking history sync from Android after restart", flush=True)
                    submit(linked, "sync_history", linked_pass, peer_id)
                    status = linked.locator("#device-text-status")
                    expect(linked.locator("#device-text-submit")).to_be_enabled(timeout=16000)
                    # Distinguish a refused request on the phone from a lost
                    # response. Never print the copy, chat or router details.
                    phone.step("ownersync", key=key, peer=peer_id)
                    self.assertIn("History is up to date", status.inner_text())
                    for text in ("Started on Android", "Before linking", "While Android was stopped",
                                 "Reply from Linux", "Back on Android"):
                        expect(messages.get_by_text(text, exact=True)).to_have_count(1)
                    phone.step("ownerunshare", key=key, peer=peer_id)
                    submit(linked, "sync_history", linked_pass, peer_id)
                    expect(status).to_contain_text("No history update", timeout=16000)
                    if share_multiple:
                        print("Checking continued sync for the other chat", flush=True)
                        send(second, "Other chat after withdrawal")
                        card = second.locator(".msg-card").filter(has_text="Other chat after withdrawal")
                        expect(card.locator(".receipt-DeliveredToRecipient, .receipt-ReadByRecipient")).to_have_count(
                            1, timeout=16000)
                        submit(linked, "sync_history", linked_pass, other_id)
                        expect(status).to_contain_text("History is up to date", timeout=16000)
                        expect(messages.get_by_text("Other chat after withdrawal", exact=True)).to_have_count(1)
                        expect(messages).not_to_contain_text("Back on Android")
                    send(peer, "Inbox after stopping history")
                    submit(linked, "receive_inbox", linked_pass, peer_id)
                    expect(messages.get_by_text("Inbox after stopping history", exact=True)).to_have_count(1, timeout=16000)
                expect(timeline.get_by_text("Started on Android", exact=True)).to_have_count(1)
                expect(timeline.get_by_text("Back on Android", exact=True)).to_have_count(1)
                destination = review_destinations(peer)
                expect(destination).to_have_count(1)
                self.assertTrue(destination.locator("code").inner_text() == key)
                peer.locator("#modal-vault [data-close-modal]").click()
                phone.step("ownerwithdraw", key=key)
                destination = review_destinations(peer)
                expect(peer.locator("#device-text-status")).to_contain_text("No active linked devices")
                expect(destination).to_have_count(0)
                linked.close()
                linked_process.stop()
                peer.locator("#modal-vault [data-close-modal]").click()

                # Reverse roles on the same verified DM. The second Linux
                # device belongs to the contact and gets its own empty vault.
                print("Checking Android as the accepting contact", flush=True)
                if routed_approval:
                    # A launcher-provided relay can be live but not yet saved.
                    connections = api(peer, "status")["relay_connections"]
                    if not any(row.get("saved_spec") == spec for row in connections["entries"]):
                        self.assertTrue(any(row.get("save_spec") == spec for row in connections["entries"]))
                        api(peer, "peers/save", {"peer_spec": spec})
                _, linked = launch("contact-linked")
                key, request = request_linux_link(linked)
                open_links(peer)
                peer.locator("#link-owner-request").fill(request)
                peer.locator("#link-owner-device").fill(key)
                peer.locator("#link-owner-password").fill(peer_pass)
                peer.locator("#link-approve button").click()
                expect(peer.locator("#link-owner-status")).to_contain_text("Approved.")
                linked.locator("#link-proof").fill(peer.locator("#link-approval-code").input_value())
                linked.locator("#link-original-id").fill(peer_id)
                linked.locator("#link-finish-password").fill(linked_pass)
                linked.locator("#link-finish-only").click()
                expect(linked.locator("#link-new-status")).to_contain_text("Account link confirmed")
                self.assertFalse((self.temp_dir / "contact-linked" / "vault.db").exists())
                if approval_qr:
                    # Read the ID from the unlocked linked device. The separate
                    # approval comes from its original account after this.
                    linked.locator("#link-new > summary").click()
                    expect(linked.locator("#link-device-id")).to_be_empty()
                    linked.locator("#link-new > summary").click()
                    linked.locator("#link-password").fill(linked_pass)
                    linked.locator("#link-resume").click()
                    expect(linked.locator("#link-new-status")).to_contain_text("Account link confirmed")
                    linked.locator("#link-device-source > summary").click()
                    device_image = linked.locator("#link-device-source-qr").evaluate(
                        "canvas => canvas.toDataURL().split(',')[1]")
                    linked.locator("#link-device-source > summary").click()
                linked.locator("#device-text-title").click()
                submit(linked, "request_inbox", linked_pass, owner_id)
                if not peer.locator("#device-text[open]").count():
                    peer.locator("#device-text-title").click()
                def approve_for_android(request, duration=None):
                    action = "send_approval_inbox" if routed_approval else "approve_inbox"
                    if routed_approval:
                        # Android validates the request when the packet arrives,
                        # before the review form opens. Wait for its issue second.
                        phone.step("ownerclock", issued_by=int(time.time()))
                    submit(peer, action, peer_pass, owner_id, request, duration=duration)
                    if routed_approval:
                        expect(peer.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
                        return {"routed": True}
                    sealed = handoff(peer)
                    if approval_qr:
                        images = transfer_images(peer.locator("#device-text-qrs"), 4, "Scan inbox approval")
                        return {"qr": images, "expected": sealed}
                    return {"approval": sealed}

                def accept_on_android(step, grant):
                    fields = dict(peer=peer_id, key=key, issued_by=int(time.time()))
                    if approval_qr and step == "owneraccept":
                        phone.step(step, prepareDevice=True, **fields)
                        phone.step("owneracceptid", qr=device_image, expected="WBG-LINK-DEVICE-1:" + key,
                                   prepareApproval=True, **fields)
                    elif approval_qr:
                        phone.step(step, prepareApproval=True, **fields)
                    phone.step(step, fromResult=retry_from_result, **fields, **grant)

                approval_code = approve_for_android(handoff(linked))
                peer.close()
                contact_process.stop()

                def retry_on_phone(confirmation):
                    # No test clock and no access to the fallback code. Leave
                    # the linked client idle until the first window has closed.
                    print("Checking expired attempt on Android", flush=True)
                    if retry_from_result:
                        time.sleep(61)
                    else:
                        previous = phone.stop_for_restart()
                        time.sleep(61)
                        phone.resume_after_stop(previous)
                        phone.step("ownerreopen")
                    # Keep the recipient offline until the retry is committed.
                    # An earlier receipt would correctly invalidate the review.
                    phone.step("ownerretry", peer=peer_id, key=key, confirmation=confirmation,
                               fromResult=retry_from_result, byDelivery=not (routed_approval or retry_from_result))
                    if not confirmation:
                        start_setup_wait(owner_id)

                accept_on_android("owneraccept", approval_code)
                if miss_signals or retry_from_result:
                    retry_on_phone(False)
                    expect(linked.locator("#device-text-status")).to_contain_text("You can reply", timeout=35000)
                    expect(linked.locator("#device-text-messages")).to_be_empty()
                phone.step("ownerpeersend")
                submit(linked, "receive_inbox", linked_pass, owner_id)
                messages = linked.locator("#device-text-messages")
                sent, reply = "To the linked contact", "From the linked contact"
                expect(messages.get_by_text(sent, exact=True)).to_have_count(1, timeout=16000)
                expect(messages).not_to_contain_text("Back on Android")
                submit(linked, "reply_inbox", linked_pass, owner_id, reply)
                expect(linked.locator("#device-text-status")).to_contain_text("Reply delivered", timeout=16000)
                phone.step("ownerpeerreply", peer=peer_id, key=key)
                print("Checking account catch-up after Android contact delivery", flush=True)
                contact_process, peer = launch("contact")
                peer.locator("#gate-unlock-passphrase").fill(peer_pass)
                peer.locator("#gate-unlock-button").click()
                peer.locator("#contacts-list button.nav-item").click()
                timeline = peer.locator("#message-timeline")
                for message in (sent, reply):
                    expect(timeline.get_by_text(message, exact=True)).to_have_count(1, timeout=35000)
                # Switch from the short grant to a day. All three roles must
                # choose the new duration before the linked device can finish.
                submit(linked, "renew_inbox", linked_pass, owner_id, duration="one_day")
                renewal = handoff(linked)
                open_links(peer)
                if not peer.locator("#device-text[open]").count():
                    peer.locator("#device-text-title").click()
                approval_code = approve_for_android(renewal, duration="one_day")
                accept_on_android("ownerrenew", approval_code)
                peer.locator("#modal-vault [data-close-modal]").click()
                if miss_signals or retry_from_result:
                    retry_on_phone(True)
                submit(linked, "fetch_inbox", linked_pass, owner_id)
                expect(linked.locator("#device-text-status")).to_contain_text("Renewal confirmed", timeout=16000)
                phone.step("ownerpeersend", renewed=True)
                submit(linked, "receive_inbox", linked_pass, owner_id)
                renewed, response = "After Android renewal", "Reply after Android renewal"
                expect(messages.get_by_text(renewed, exact=True)).to_have_count(1, timeout=16000)
                submit(linked, "reply_inbox", linked_pass, owner_id, response)
                expect(linked.locator("#device-text-status")).to_contain_text("Reply delivered", timeout=16000)
                phone.step("ownerpeerreply", peer=peer_id, key=key, renewed=True)
                for message in (renewed, response):
                    expect(timeline.get_by_text(message, exact=True)).to_have_count(1, timeout=35000)
                phone.step("ownerpeerstop", peer=peer_id, key=key)
                expect(timeline.get_by_text("After stopping delivery", exact=True)).to_have_count(1, timeout=20000)
                for message in (sent, reply, renewed, response):
                    expect(timeline.get_by_text(message, exact=True)).to_have_count(1)
                browser.close()
                return
            original, owner = launch("original")
            owner_id = create(owner, "pilot", owner_pass)
            first_private = not (phone or routed_approval or routed_request or restart_contact or recover or restore_contact)
            # Router QR codes are available only for saved live connections.
            if first_private or new_messages_only or (receive_groups and phone.camera):
                connections = api(owner, "status")["relay_connections"]
                if not any(row.get("saved_spec") == spec for row in connections["entries"]):
                    api(owner, "peers/save", {"peer_spec": spec})
            if mixed_activity or paused_renewals:
                second_process, second, other_id = verified_peer("second", "sailor")
            contact_process, peer, peer_id = verified_peer("contact", "diver")
            if private_group and not phone:
                copied_peers = {peer_id: peer}
                for alias in ("sailor", "shore", "coral", "marlin"):
                    _, page, contact = verified_peer(alias, alias)
                    copied_peers[contact] = page
            if multiple or (phone and not linked_replies) or share_multiple:
                second_process, second, other_id = verified_peer("second", "sailor")
            if phone and not linked_replies and not new_messages_only:
                third_process, third, offline_id = verified_peer("offline-peer", "shore")
                if receive_groups:
                    group_peers = [("diver", peer, peer_id), ("sailor", second, other_id), ("shore", third, offline_id)]
                    for alias in ("coral", "marlin"):
                        _, page, contact = verified_peer(alias, alias)
                        group_peers.append((alias, page, contact))
                else:
                    third.close()
                    third_process.stop()
            if recover_history:
                # Only one of these texts fits in a 12 KiB history page.
                # After the first export, 13 pages cannot fit in a single
                # seven-second check with 600 ms between page requests.
                for contact, label in [(peer_id, "diver"), (other_id, "sailor")]:
                    for index in range(14):
                        api(owner, f"dms/{contact}/send", {"body": f"Recovery {label} {index} " + "x" * 6500})

            linked = None
            if linked_replies:
                linked_process, linked = launch("linked")
                linux_key, linux_code = request_linux_link(linked)
                open_links(owner)
                owner.locator("#link-owner-request").fill(linux_code)
                owner.locator("#link-owner-device").fill(linux_key)
                owner.locator("#link-owner-password").fill(owner_pass)
                owner.locator("#link-approve button").click()
                expect(owner.locator("#link-owner-status")).to_contain_text("Approved.")
                linked.locator("#link-proof").fill(owner.locator("#link-approval-code").input_value())
                linked.locator("#link-original-id").fill(owner_id)
                linked.locator("#link-finish-password").fill(linked_pass)
                linked.locator("#link-finish-copy").click()
                expect(linked.locator("#history-request-result")).to_be_visible()
                owner.locator("#modal-vault [data-close-modal]").click()
            if phone:
                phone.start(spec)
                request = phone.step("request")
                key, code = request["key"], request["code"]
            else:
                linked_process, linked = launch("linked")
                key, code = request_linux_link(linked)
            open_links(owner)
            owner.locator("#link-owner-request").fill(code)
            owner.locator("#link-owner-device").fill(request["device_code"] if phone else key)
            if phone:
                expect(owner.locator("#link-owner-groups")).to_have_text(
                    " ".join(key[i:i + 8] for i in range(0, 64, 8)))
                owner.locator("#link-device-checked").check()
            owner.locator("#link-owner-password").fill(owner_pass)
            owner.locator("#link-approve button").click()
            expect(owner.locator("#link-owner-status")).to_contain_text("Approved.")
            proof = owner.locator("#link-approval-code").input_value()
            if receive_groups:
                exercise_receive_groups()
                browser.close()
                return
            if phone:
                def desktop_qr(page):
                    return page.locator("#link-owner-qr").evaluate("e => e.toDataURL().split(',')[1]")

                def copy_fields(code, selector):
                    fields = {"copy": code}
                    if not phone.camera:
                        return fields
                    panel = owner.locator(selector)
                    count = {1366: 1, 5462: 4, 21846: 16}.get(len(code.removeprefix("WBG-HISTORY-COPY-2:")))
                    if not count:
                        expect(panel.locator("details")).to_have_count(0)
                        return fields
                    frames = transfer_images(panel, count, "Scan encrypted copy")
                    print(f"Checking encrypted copy with {count} QR image(s)", flush=True)
                    fields["qr"] = frames
                    return fields

                account_image = None
                if phone.camera:
                    phone.step("approval", approval=proof, qr=desktop_qr(owner))
                    account_toggle = owner.locator("#link-account-source > summary")
                    account_toggle.click()
                    expect(owner.locator("#link-owner-qr")).to_be_hidden()
                    expect(owner.locator("#link-account-source-id")).to_have_text(owner_id)
                    account_image = owner.locator("#link-account-source-qr").evaluate("e => e.toDataURL().split(',')[1]")
                # Exercise first approval through inbox setup in one WebView.
                # Keep the separate recovery run's restart before sharing.
                lab_setup = bool(phone.lab_router and group_renewal)
                update = phone.step("confirm", approval=proof, account=owner_id, qr=account_image,
                                    first_share=group_renewal,
                                    direct_sync=recover_history or lab_setup or paused_renewals == "shared",
                                    inboxes_only=new_messages_only)
                if phone.camera:
                    account_toggle.click()
                if new_messages_only:
                    self.assertNotIn("code", update)
                    exercise_new_messages_only()
                    browser.close()
                    return
                if paused_renewals == "shared":
                    grant_initial_sync(update["code"], other_id)
                    phone.step("share", peer=peer_id, other=other_id, copy=handoff(owner))
                    owner.locator("#device-text-title").click()
                    exchange_linked_replies()
                    browser.close()
                    return
                if lab_setup:
                    grant_initial_sync(update["code"], other_id)
                elif recover_history:
                    phone.restart()
                    request = phone.step("resume_sync_request", key=key, account=owner_id)
                    self.assertTrue(request["code"] == update["code"])
                    grant_initial_sync(request["code"], other_id)
                else:
                    expect(owner.locator("#link-first-copy code")).to_have_text(key)
                    owner.locator("#link-first-copy").get_by_role("button", name="Choose what to copy to this device").click()
                    expect(owner.locator("#link-owner-result")).to_be_hidden()
                    expect(owner.locator("#history-device")).to_have_value(key)
                    expect(owner.locator("#history-contact")).to_have_value("")
                    expect(owner.locator("#history-request")).to_have_value("")
                    owner.locator("#history-contact").select_option(
                        "contacts-only" if share_multiple and not miss_signals else peer_id
                    )
                    if miss_signals:
                        # Only the first contact's texts may accompany the second
                        # name. Leave the third verified contact out entirely.
                        scopes = owner.locator("#history-choices select")
                        expect(scopes).to_have_count(2)
                        for scope in scopes.all():
                            expect(scope).to_have_value("")
                            if scope.get_attribute("data-contact") == other_id:
                                owner.locator("#history-owner-pass").fill(owner_pass)
                                scope.select_option("name")
                                expect(owner.locator("#history-owner-pass")).to_have_value("")
                    elif share_multiple:
                        # Leave the third verified contact off the phone.
                        choices = owner.locator("#history-choices input")
                        expect(choices).to_have_count(3)
                        for choice in choices.all():
                            if choice.input_value() in (peer_id, other_id):
                                choice.check()
                    owner.locator("#history-request").fill(update["code"])
                    owner.locator("#history-owner-pass").fill(owner_pass)
                    owner.locator('button[value="history_export"]').click()
                    expect(owner.locator("#history-output")).to_be_visible()
                    request = phone.step("history", key=key,
                                         multiple=share_multiple, peer=peer_id, other=other_id if share_multiple else None,
                                         mixed=miss_signals, **copy_fields(owner.locator("#history-copy").input_value(),
                                                                         "#history-copy-qrs"))
                    if recover_manual:
                        # Push the saved recent text beyond the first full export.
                        for index in range(10):
                            api(owner, f"dms/{peer_id}/send", {"body": f"Recovery diver {index} " + "x" * 6500})
                        for phase in ("manual_page", "manual_done"):
                            owner.locator("#history-contact").select_option(peer_id)
                            owner.locator("#history-request").fill(request["code"])
                            owner.locator("#history-full").check()
                            owner.locator("#history-owner-pass").fill(owner_pass)
                            owner.locator('button[value="history_export"]').click()
                            expect(owner.locator("#history-output")).to_be_visible()
                            phone.step(phase, peer=peer_id, copy=owner.locator("#history-copy").input_value())
                            if phase == "manual_page":
                                phone.restart()
                                resume = phone.step if phone.lab_router else phone.step_without_router
                                request = resume("resume_manual", key=key, account=owner_id, peer=peer_id)
                        browser.close()
                        return
                    owner.locator("#history-owner > summary").click()
                    if linked_replies:
                        exchange_linked_replies()
                        browser.close()
                        return
                    owner.locator("#device-text-title").click()
                additional = other_id if share_multiple else None
                # Exercise a larger sealed copy without changing the one-part
                # directory transfer or the four-part renewal scenario.
                large_copy = phone.camera and share_multiple and not (
                    group_renewal or recover_history or recover_expired or recover_setup_pair or miss_signals)
                if large_copy:
                    api(owner, f"dms/{peer_id}/send", {"body": "Larger QR transfer " + "z" * 4300})
                if not (recover_history or lab_setup):
                    submit(owner, "share_history", owner_pass, peer_id, request["code"],
                           additional=(other_id, offline_id) if recover_expired else additional)
                shared = copy_fields(handoff(owner), "#device-text-qrs")
                if large_copy:
                    self.assertEqual(len(shared["qr"]), 16)
                phone.step("share", peer=peer_id, other=additional, partial=recover_history,
                           save_setup=group_renewal or recover_expired or recover_setup_pair, triple=recover_expired,
                           large_copy=large_copy, lab_setup=lab_setup, **shared)
                if lab_setup:
                    phone.step("labrouter", peer=peer_id, other=additional)
                router_image = None
                if phone.camera and (recover_history or (phone.background_inbox and not share_multiple)
                                     or (group_renewal and not phone.lab_router)):
                    invitation = owner.locator("#device-text-router-qr")
                    invitation.locator("summary").click()
                    self.assertTrue(invitation.locator("code").inner_text() == spec)
                    expect(invitation.locator("canvas")).to_be_visible()
                    expect(owner.locator("#device-text-qrs canvas")).to_be_hidden()
                    router_image = invitation.locator("canvas").evaluate("e => e.toDataURL().split(',')[1]")
                    owner.locator("#device-text-qrs summary").click()
                    expect(owner.locator("#device-text-qrs canvas")).to_be_visible()
                    expect(invitation.locator("canvas")).to_be_hidden()
                owner.locator("#device-text-title").click()
                if restore_profile:
                    exercise_restored_profile()
                    browser.close()
                    return
                if restore_link:
                    exercise_restored_link()
                    browser.close()
                    return
                if recover_setup_pair:
                    exercise_setup_pair()
                    browser.close()
                    return
                if recover_expired:
                    exercise_expiry()
                    browser.close()
                    return
                if recover_history:
                    chats = {"peer": peer_id, "other": other_id}
                    phone.step("partial_history", qr=router_image, **chats)
                    phone.restart()
                    progress = phone.step("resume_history", key=key, account=owner_id, **chats)
                    for _ in range(4):
                        if progress["complete"]:
                            break
                        progress = phone.step("continue_history", **chats)
                    self.assertTrue(progress["complete"], "Shared history did not catch up")
                    # Keep a signed contact copy pending while a foreground
                    # check overtakes it. The phone holds no inbox grant.
                    delayed = phone.step("late_request")
                    old_name = api(owner, "account/device-link", {
                        "action": "history_export", "passphrase": owner_pass, "account": owner_id,
                        "device": key, "request": delayed["code"], "contact": peer_id,
                        "contacts_only": True, "consent": True,
                    })["sealed"]
                    phone.step("wait_changes", **chats)
                    owner.wait_for_timeout(2000)
                    api(owner, "contacts/display-name", {
                        "account_id": owner_id, "contact_id": peer_id, "expected": "diver",
                        "name": "Dive partner", "reset": False,
                    })
                    api(owner, f"dms/{peer_id}/send", {"body": "After catch-up"})
                    phone.step("late_synced", **chats)
                    phone.restart()
                    phone.step("recovery_review", key=key, account=owner_id, copy=old_name, **chats)
                    # Enter must continue on the middle page, not skip to
                    # the newest one. The phone has no live inbox grant.
                    texts = [f"Page boundary {i:02d}" for i in range(101)]
                    for text in texts:
                        api(second, f"dms/{owner_id}/send", {"body": text})
                    deadline = time.monotonic() + 20
                    while True:
                        messages = api(owner, f"dms/{other_id}/messages")["messages"]
                        if set(texts).issubset(m["body"] for m in messages):
                            break
                        if time.monotonic() >= deadline:
                            self.fail("Original desktop did not receive all page boundary texts")
                        time.sleep(0.25)
                    phone.step("recovery_group", **chats)
                    browse = phone.step if phone.lab_router else phone.step_without_router
                    browse("recovery_done", **chats)
                    browser.close()
                    return
                if not share_multiple:
                    # Only the second chat has no full-history checkpoint.
                    # Hold its export until the phone has newer inbox texts.
                    delayed = phone.step("late_request")
                    owner.locator("#history-owner > summary").click()
                    owner.locator("#history-contact").select_option(other_id)
                    owner.locator("#history-device").fill(key)
                    owner.locator("#history-request").fill(delayed["code"])
                    owner.locator("#history-owner-pass").fill(owner_pass)
                    owner.locator('button[value="history_export"]').click()
                    expect(owner.locator("#history-output")).to_be_visible()
                    delayed_copy = owner.locator("#history-copy").input_value()
                    owner.locator("#history-owner > summary").click()
                retry_initial = routed_approval and not share_multiple and not phone.lab_router
                if retry_initial:
                    # Miss the first request entirely. Keep the same vault and
                    # pinned router across the restart on each end.
                    owner.close()
                    original.stop()
                phone.background()
                start_inbox = phone.step_without_router if retry_initial else phone.step
                first_inbox = start_inbox("resume", key=key, account=owner_id, peer=peer_id, routed=routed_approval,
                                          other=other_id if group_setup else None, saved_setup=group_renewal,
                                          keepSharing=keep_sharing)
                if retry_initial:
                    phone.restart()
                    original, owner = reopen_original()
                    open_links(owner)
                    owner.locator("#device-text-title").click()
                    owner.locator("#device-text-action").select_option("review_inbox")
                    owner.locator("#device-text-select").select_option(peer_id)
                    owner.locator("#device-text-router").fill(spec)
                    owner.locator("#device-text-pass").fill(owner_pass)
                    owner.locator("#device-text-consent").check()
                    owner.locator("#device-text-submit").click()
                    expect(owner.locator("#device-text-status")).to_contain_text("No current requests here")
                    owner.locator("#device-text-title").click()
                    phone.step("retry_initial", key=key, account=owner_id, peer=peer_id)
                if group_setup:
                    second_deadline = time.monotonic() + 15 * 60 + 2
                if routed_approval:
                    self.assertEqual(set(first_inbox), {"ok"})
                else:
                    inbox_code = first_inbox["code"]
            else:
                linked.locator("#link-proof").fill(proof)
                linked.locator("#link-original-id").fill(owner_id)
                linked.locator("#link-finish-password").fill(linked_pass)
                if private_group:
                    linked.locator("#link-finish-copy").click()
                    expect(linked.locator("#history-request-result")).to_be_visible()
                    choose_copied_inboxes(copied_peers)
                    browser.close()
                    return
                if restart_contact:
                    linked.locator("#link-sync-options > summary").click()
                    linked.locator("#link-finish-single").click()
                else:
                    linked.locator("#link-finish-only").click()
                expect(linked.locator("#link-new-status")).to_contain_text("Account link confirmed")
                if share_multiple:
                    share_both()
                    browser.close()
                    return
                if multiple:
                    check_both([(peer, peer_id, "First contact only"), (second, other_id, "Second contact only")])
                    browser.close()
                    return
                if restart_contact or routed_request:
                    if not restart_contact:
                        linked.locator("#history-target > summary").click()
                        linked.locator('#history-receive details:has(button[value="history_catchup"]) > summary').click()
                        linked.locator("#history-target-pass").fill(linked_pass)
                        linked.locator('button[value="history_catchup"]').click()
                    expect(linked.locator("#history-request-result")).to_be_visible()
                    request = linked.locator("#history-request-code").input_value()
                    if restart_contact:
                        self.assertTrue(request.startswith("WBG-CATCHUP-1:"))
                        expect(linked.locator("#history-target-pass")).to_have_value("")
                        grant_initial_sync(request)
                    else:
                        owner.locator("#device-text-title").click()
                        submit(owner, "share_history", owner_pass, peer_id, request)
                    expect(owner.locator("#device-text-output")).to_be_visible()
                    linked.locator("#history-sealed").fill(owner.locator("#device-text-code").input_value())
                    linked.locator("#history-target-pass").fill(linked_pass)
                    linked.locator('button[value="history_import"]').click()
                    expect(linked.locator("#history-target-status")).to_contain_text("Shared history configured")
                    expect(linked.locator("#history-view")).to_contain_text("Before linking")
                    if routed_approval:
                        choose_from_chat("Set up this inbox", "send_request_inbox", peer_id)
                    else:
                        linked.locator("#history-sync").click()
                        expect(linked.locator("#device-text-action")).to_have_value("sync_history")
                    expect(linked.locator("#device-text-contact")).to_have_value(peer_id)
                    expect(linked.locator("#device-text-pass")).to_have_value("")
                    expect(linked.locator("#device-text-consent")).not_to_be_checked()
                    if not routed_approval:
                        owner.locator("#device-text-title").click()
                else:
                    linked.locator("#device-text-title").click()
                submit(linked, "send_request_inbox" if routed_approval else "request_inbox", linked_pass, peer_id)
                expect(linked.locator("#device-text-output")).to_be_visible()
                if routed_approval:
                    expect(linked.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
                else:
                    inbox_code = linked.locator("#device-text-code").input_value()
            if first_private:
                owner.locator("#link-first-copy").get_by_role("button", name="Set up new messages only").click()
                expect(owner.locator("#link-approval-code")).to_have_value("")
                expect(owner.locator("#device-text-select")).to_have_value("")
                owner.locator("#device-text-select").select_option(peer_id)
                expect(owner.locator("#device-text-help code")).to_have_text(key)
                owner.locator("#device-text-pass").fill(owner_pass)
                owner.locator("#device-text-consent").check()
                owner.locator("#device-text-submit").click()
                review = owner.locator("#device-text-messages")
                expect(review.locator("article code")).to_have_text(key)
                review.get_by_text("Show contact ID for a linked phone", exact=True).click()
                canvas = review.locator("details:not(.contact-router) canvas")
                expect(canvas).to_be_visible()
                if shutil.which("zbarimg"):
                    scan = subprocess.run(["zbarimg", "--quiet", "--raw", "-"],
                                          input=canvas.screenshot(), capture_output=True, timeout=8)
                    self.assertTrue(scan.returncode == 0 and scan.stdout.strip() ==
                                    ("WBG-INBOX-CONTACT-1:" + peer_id).encode())
                router = review.locator(".contact-router")
                router.locator("summary").click()
                expect(canvas).to_be_hidden()
                expect(router.locator("code")).to_have_text(spec)
                if shutil.which("zbarimg"):
                    scan = subprocess.run(["zbarimg", "--quiet", "--raw", "-"],
                                          input=router.locator("canvas").screenshot(), capture_output=True, timeout=8)
                    self.assertTrue(scan.returncode == 0 and scan.stdout.strip() == spec.encode())
                router.get_by_role("button", name="Use this router for approval").click()
                expect(owner.locator("#device-text-action")).to_have_value("approve_inbox")
                expect(owner.locator("#device-text-key")).to_have_value(key)
                expect(owner.locator("#device-text-select")).to_have_value(peer_id)
                expect(owner.locator("#device-text-consent")).not_to_be_checked()
                expect(owner.locator("#device-text-router")).to_have_value(spec)
                for name in ("input", "pass"):
                    expect(owner.locator("#device-text-" + name)).to_have_value("")
                expect(canvas).to_have_count(0)
            elif routed_approval and not phone:
                review_after_copy()
            else:
                owner.locator("#device-text-title").click()
            if routed_approval:
                # Never read or enter either fallback code during routed setup.
                submit(owner, "forward_request_inbox", owner_pass, peer_id, duration="one_day")
                expect(owner.locator("#device-text-status")).to_contain_text("No matching new inbox request")
                review_received(owner, owner_pass, peer_id, "forward_request_inbox",
                                other=other_id if group_setup else None)
                expect(owner.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
                expect(owner.locator("#device-text-input")).to_be_hidden()
                approval = None
            elif first_private:
                owner.locator("#device-text-input").fill(inbox_code)
                owner.locator("#device-text-pass").fill(owner_pass)
                owner.locator("#device-text-consent").check()
                owner.locator("#device-text-submit").click()
                approval = handoff(owner)
            else:
                submit(owner, "approve_inbox", owner_pass, peer_id, inbox_code)
                approval = handoff(owner)
            if group_setup:
                other_approval = None
            elif phone:
                other_request = phone.step("second", peer=other_id)["code"]
                # The signed preview starts at request creation, before approval.
                second_deadline = time.monotonic() + 15 * 60 + 2
                submit(owner, "approve_inbox", owner_pass, other_id, other_request)
                other_approval = handoff(owner)
            if restart_contact:
                # The contact has not accepted yet. Review only the original's
                # local approval without a router, message, or grant code.
                owner.locator("#link-roster").get_by_role("button", name="Manage device…").click()
                owner.locator("#link-inbox-approvals").click()
                expect(owner.locator("#device-text-action")).to_have_value("review_approvals_inbox")
                self.assertTrue(owner.locator("#device-text-key").input_value() == key)
                expect(owner.locator("#device-text-router")).to_be_hidden()
                expect(owner.locator("#device-text-select")).to_be_hidden()
                expect(owner.locator("#device-text-output")).to_be_hidden()
                expect(owner.locator("#device-text-pass")).to_have_value("")
                expect(owner.locator("#device-text-consent")).not_to_be_checked()
                owner.locator("#device-text-pass").fill(owner_pass)
                owner.locator("#device-text-consent").check()
                with owner.expect_response(lambda r: r.url.endswith("/api/v1/desktop/device-inbox")) as captured:
                    owner.locator("#device-text-submit").click()
                review = captured.value.json()
                self.assertEqual(set(review), {"device", "paused", "approvals"})
                self.assertTrue(review["device"] == key and review["paused"] is False)
                entry, = review["approvals"]
                self.assertEqual(set(entry), {"contact", "expires_at"})
                self.assertTrue(entry["contact"] == peer_id and time.time() + 23 * 3600 < entry["expires_at"])
                rows = owner.locator("#device-text-messages article")
                expect(rows).to_have_count(1)
                self.assertTrue(rows.locator("code").inner_text() == peer_id)
                expect(rows).to_contain_text("Approved until")
                expect(rows.locator("button")).to_have_count(0)
            owner.close()
            original.stop()
            if first_private:
                # Start listening before the contact accepts, with the
                # original process stopped and no prior failed check.
                start_setup_wait(peer_id)
            accept_inbox(peer, approval)
            if recover:
                recover_with_contact()
                browser.close()
                return
            if restore_contact:
                peer.close()
                contact_process.stop()
                database = self.temp_dir / "contact" / "vault.db"
                backup = self.temp_dir / "contact-copy"
                shutil.copy2(database, backup)
                backup.replace(database)
                peer = reopen_contact()
                send(peer, "After restoring")
                submit(linked, "check_inbox", linked_pass, peer_id)
                expect(linked.locator("#device-text-status")).to_contain_text("No new texts", timeout=16000)
                expect(linked.locator("#device-text-messages")).not_to_contain_text("After restoring")
                _, reopened = reopen_original()
                expect(reopened.locator("#message-timeline").get_by_text("After restoring", exact=True)).to_have_count(
                    1, timeout=20000,
                )
                browser.close()
                return
            if not phone and not restart_contact:
                # No new text from the contact and no original client.
                if not first_private:
                    submit(linked, "check_inbox", linked_pass, peer_id)
                expect(linked.locator("#device-text-status")).to_contain_text(
                    "You can reply", timeout=35000 if first_private else 16000,
                )
                if routed_request:
                    expect(linked.locator("#device-text-messages")).to_contain_text("Before linking")
                else:
                    expect(linked.locator("#device-text-messages")).to_be_empty()
                submit(linked, "reply_inbox", linked_pass, peer_id, "Started on the linked device")
                expect(linked.locator("#device-text-status")).to_contain_text("Reply delivered", timeout=16000)
                for page, selector in ((peer, "#message-timeline"), (linked, "#device-text-messages")):
                    expect(page.locator(selector).get_by_text("Started on the linked device", exact=True)).to_have_count(1)
            send(peer, "While away")
            if phone:
                # For the saved-route run, close the phone before the
                # second contact accepts. Keep the original desktop off.
                restart_setup = miss_signals or group_renewal
                if restart_setup:
                    setup_pid = phone.stop_for_restart()
                accept_inbox(second, other_approval)
                if miss_signals:
                    retry_signal(second, False)
                if restart_setup:
                    phone.resume_after_stop(setup_pid)
                # The second inbox can start with no new text, even if it already has saved history.
                phone.step("start", peer=other_id, multiple=share_multiple, restarted=restart_setup,
                           saved_setup=group_renewal, key=key, account=owner_id, other=peer_id if restart_setup else None)
                expect(second.locator("#message-timeline").get_by_text(
                    "Started on the phone", exact=True,
                )).to_have_count(1)
                expect(peer.locator("#message-timeline")).not_to_contain_text("Started on the phone")
                send(second, "Second contact only")
                phone.background()
                # A grouped setup check may already have collected the first
                # text. Reopening must not report that delivery a second time.
                phone.step("offline", key=key, account=owner_id)
                phone.background()
                offline_exchange()
                phone.step("phone")
                phone.background()
                staged_reply = routed_approval and not share_multiple
                phone.step("batch", key=key, account=owner_id, peer=peer_id, other=other_id,
                           multiple=share_multiple, arrivals=staged_reply, recovered=restart_setup)
                phone.step("selected", peer=other_id)
                expect(second.locator("#message-timeline").get_by_text("For the second contact", exact=True)).to_have_count(1)
                expect(peer.locator("#message-timeline")).not_to_contain_text("For the second contact")
                shared_followup = (share_multiple and routed_approval and not group_renewal
                                   and not phone.lab_router and not phone.background_inbox)
                if share_multiple and routed_approval and not group_renewal:
                    # Neither inbox has a saved address yet. Reconstruct the
                    # receive-only group from the phone's own session pins.
                    phone.restart(share="followup" if shared_followup else None)
                    pair = dict(key=key, account=owner_id, peer=peer_id, other=other_id)
                    if shared_followup:
                        phone.step_without_router("search_saved", **pair)
                        phone.back()
                        phone.step("search_back", **pair)
                        phone.back()
                    phone.step("unsaved_pair", searched=shared_followup, **pair)
                if staged_reply or group_renewal:
                    phone.restart(share="reply" if group_renewal and not phone.lab_router else None)
                    if staged_reply:
                        phone.step("last_chat", key=key, account=owner_id, peer=other_id, other=peer_id)
                    phone.step("new_texts", key=key, account=owner_id, peer=peer_id, quick=group_renewal)
                phone.step("check", peer=peer_id, remember=share_multiple)
                if group_renewal and not phone.lab_router:
                    phone.step("shared_reply", peer=peer_id)
                if not share_multiple:
                    phone.step("late_import", peer=other_id, copy=delayed_copy)
            else:
                submit(linked, "check_inbox", linked_pass, peer_id, sync=restart_contact)
                expect(linked.locator("#device-text-messages")).to_contain_text("While away", timeout=16000)
                if restart_contact:
                    expect(linked.locator("#device-text-status")).to_contain_text("No history update")
            if phone or restart_contact:
                peer.close()
                contact_process.stop()
            if phone:
                # A direct foreground router can accept the first submission
                # while its recipient is offline. Other runs keep both local.
                single_receipt = bool(phone.background_reviewed_reply and phone.lab_router
                                      and not phone.camera and not staged_reply)
                local_draft = staged_reply or (phone.background_inbox and not phone.interrupt_background
                                               and not single_receipt)
                late_receipt = single_receipt or bool(share_multiple and phone.lab_router and not local_draft)
                if share_multiple and not phone.lab_router:
                    phone.step_without_router("reply", peer=peer_id, followup=shared_followup)
                    if shared_followup:
                        phone.step_without_router("shared_followup", peer=peer_id)
                else:
                    phone.step("reply", peer=peer_id, staged=local_draft,
                               labChat=bool(phone.lab_router and not share_multiple))
                phone.restart()
                phone.step("pending", key=key, account=owner_id, peer=peer_id, other=other_id,
                           remember=share_multiple, staged=local_draft, mixed=shared_followup)
                phone.step("editpending", peer=peer_id, other=other_id, remember=share_multiple,
                           staged=local_draft, singleReceipt=single_receipt)
                if single_receipt:
                    # Rebuild the review from the vault, with no saved router.
                    # The contact is still stopped. Consent comes after delivery.
                    phone.restart()
                    phone.step("single_receipt", key=key, account=owner_id, peer=peer_id)
                if phone.interrupt_background:
                    # The second chat must also have a real in-flight reply.
                    # A different draft behind the first head stays private.
                    second.close()
                    second_process.stop()
                    phone.step("second_pending", peer=other_id)
                    phone.restart()
                    phone.step("receipt_group", key=key, account=owner_id, peer=peer_id, other=other_id)
                    second_process, second = reopen_recipient("second")
                    expect(second.locator("#message-timeline").get_by_text(
                        "Another pending reply", exact=True)).to_have_count(1, timeout=20000)
            else:
                linked.set_viewport_size({"width": 375, "height": 812})
                linked.locator("#device-text-reply-here").get_by_role("button", name="Reply in this chat").click()
                expect(linked.locator("#device-text-contact")).to_have_value(peer_id)
                expect(linked.locator("#device-text-router")).to_have_value(spec)
                expect(linked.locator("#device-text-pass")).to_have_value("")
                expect(linked.locator("#device-text-consent")).not_to_be_checked()
                linked.locator("#device-text-input").fill("From the second device")
                thread = linked.locator("#device-text-thread")
                expect(thread).to_be_visible()
                expect(thread.get_by_text("While away", exact=True)).to_have_count(1)
                self.assertTrue(thread.evaluate("el => el.scrollWidth <= el.clientWidth"))
                if not restart_contact and not routed_request:
                    linked.locator("#device-text-draft-latest").click()
                    expect(linked.locator("#reply-activity-network")).to_be_hidden()
                    linked.locator("#reply-activity-pass").fill(linked_pass)
                    linked.locator("#reply-activity-read").click()
                    expect(linked.locator("#device-text-thread-contact")).to_contain_text("Saved page 1")
                    expect(thread.get_by_text("While away", exact=True)).to_have_count(1)
                    expect(linked.locator("#device-text-input")).to_have_value("From the second device")
                elif routed_approval:
                    linked.locator("#device-text-input").fill("Unsent original")
                    linked.locator("#device-text-later").check()
                    linked.locator("#device-text-pass").fill(linked_pass)
                    linked.locator("#device-text-consent").check()
                    linked.locator("#device-text-submit").click()
                    expect(linked.locator("#device-text-status")).to_contain_text("Saved on this device")
                    submit(linked, "review_queue_inbox", linked_pass, peer_id)
                    linked.get_by_role("button", name="Edit reply", exact=True).click()
                    linked.locator("#device-text-input").fill("From the second device")
                if not restart_contact and (not routed_request or routed_approval):
                    # The original is still closed. Receive in this editor
                    # without sharing the draft or borrowing send consent.
                    send(peer, "Before you send")
                    linked.locator("#device-text-pass").fill(linked_pass)
                    linked.locator("#device-text-consent").check()
                    linked.locator("#device-text-check-draft").click()
                    expect(linked.locator("#reply-activity-contact")).to_have_text(peer_id)
                    expect(linked.locator("#reply-activity-router")).to_have_text(spec)
                    expect(linked.locator("#reply-activity-consent")).not_to_be_checked()
                    linked.locator("#reply-activity-consent").check()
                    linked.locator("#reply-activity-pass").fill(linked_pass)
                    linked.locator("#reply-activity-read").click()
                    expect(thread.get_by_text("Before you send", exact=True)).to_have_count(1, timeout=16000)
                    expect(linked.locator("#device-text-input")).to_have_value("From the second device")
                    expect(linked.locator("#device-text-pass")).to_have_value("")
                    expect(linked.locator("#device-text-consent")).not_to_be_checked()
                    expect(peer.locator("#message-timeline")).not_to_contain_text("From the second device")
                if routed_approval:
                    expect(thread.get_by_text("Unsent original", exact=True)).to_have_count(1)
                    linked.locator("#device-text-pass").fill(linked_pass)
                    linked.locator("#device-text-consent").check()
                    linked.locator("#device-text-submit").click()
                    expect(linked.locator("#device-text-status")).to_contain_text("Unsent reply updated")
                    linked.get_by_role("button", name="Review send", exact=True).click()
                    expect(thread.get_by_text("From the second device", exact=True)).to_have_count(1)
                    expect(thread).not_to_contain_text("Unsent original")
                    expect(peer.locator("#message-timeline")).not_to_contain_text("Unsent original")
                    expect(peer.locator("#message-timeline")).not_to_contain_text("From the second device")
                linked.locator("#device-text-pass").fill(linked_pass)
                linked.locator("#device-text-consent").check()
                linked.locator("#device-text-submit").click()
                expect(thread).to_be_hidden()
                expect(linked.locator("#device-text-thread-messages")).to_be_empty()
                status = "Reply pending" if restart_contact else "Reply delivered"
                expect(linked.locator("#device-text-status")).to_contain_text(status, timeout=16000)
            if phone or restart_contact:
                peer = reopen_contact()
                if phone:
                    if late_receipt:
                        # Prove the router delivered the earlier send before
                        # the phone checks. The later draft has no send consent.
                        expect(peer.locator("#message-timeline").get_by_text(
                            "From the second device", exact=True)).to_have_count(1, timeout=20000)
                        expect(peer.locator("#message-timeline")).not_to_contain_text("After offline restart")
                        print("Checking first_from_mailbox", flush=True)
                    send(peer, "While replies are queued")
                    phone.step("receive_only", peer=peer_id, remember=share_multiple, other=other_id,
                               late_receipt=late_receipt, receiptGroup=phone.interrupt_background,
                               singleReceipt=single_receipt, staged=local_draft)
                    if phone.interrupt_background:
                        expect(second.locator("#message-timeline").get_by_text(
                            "Another pending reply", exact=True)).to_have_count(1)
                        expect(peer.locator("#message-timeline")).not_to_contain_text("Another pending reply")
                    expect(peer.locator("#message-timeline").get_by_text(
                        "From the second device", exact=True)).to_have_count(int(late_receipt))
                    expect(peer.locator("#message-timeline")).not_to_contain_text("After offline restart")
                    phone.step("retry", peer=peer_id, remember=share_multiple, other=other_id,
                               late_receipt=late_receipt)
                    phone.restart()
                    phone.step("confirmed", key=key, account=owner_id, peer=peer_id, remember=share_multiple)
                else:
                    # Restart with an unconfirmed reply. The directory can
                    # select the original retry, never replay it on unlock.
                    linked.close()
                    linked_process.stop()
                    linked_process, linked = launch("linked")
                    linked.set_viewport_size({"width": 375, "height": 812})
                    inbox_requests = []

                    def count_inbox_request(request):
                        if request.method == "POST" and request.url.endswith("/api/v1/desktop/device-inbox"):
                            inbox_requests.append(True)

                    linked.on("request", count_inbox_request)
                    expect(linked.locator("#gate-vault-discovery")).to_contain_text("Saved device link found")
                    expect(linked.locator("#link-password")).to_be_focused()
                    expect(linked.locator("#link-password")).to_have_value("")
                    linked.locator("#link-password").fill(linked_pass)
                    linked.locator("#link-resume").click()
                    title = linked.locator("#device-text-title")
                    expect(title).to_contain_text("Reply pending")
                    title.click()
                    replies = linked.locator("#device-text-unconfirmed")
                    expect(replies.locator("code")).to_have_text(peer_id)
                    expect(replies).not_to_contain_text("From the second device")
                    self.assertTrue(replies.evaluate("el => el.scrollWidth <= el.clientWidth"))
                    replies.get_by_role("button", name="Select for retry").click()
                    pending = read_saved(peer_id)
                    expect(pending).not_to_contain_text("Reply from this device")
                    choose_from_chat("Review pending reply", "check_inbox", peer_id)
                    expect(linked.locator("#device-text-action")).to_have_value("check_inbox")
                    expect(linked.locator("#device-text-contact")).to_have_value(peer_id)
                    for field in ("router", "pass", "input"):
                        expect(linked.locator("#device-text-" + field)).to_have_value("")
                    expect(linked.locator("#device-text-consent")).not_to_be_checked()
                    # The router may already have delivered the old packet.
                    # Only an explicit submission may start a new check here.
                    self.assertEqual(len(inbox_requests), 0)
                    linked.locator("#device-text-router").fill(spec)
                    linked.locator("#device-text-pass").fill(linked_pass)
                    linked.locator("#device-text-consent").check()
                    linked.locator("#device-text-submit").click()
                    expect(linked.locator("#device-text-status")).to_contain_text("Reply delivered", timeout=16000)
                    self.assertEqual(len(inbox_requests), 1)
                    linked.remove_listener("request", count_inbox_request)
                    expect(title).not_to_contain_text("Reply pending")
                    expect(replies.locator("article")).to_have_count(0)
            expect(peer.locator("#message-timeline").get_by_text("From the second device", exact=True)).to_have_count(1)
            if phone:
                expect(peer.locator("#message-timeline").get_by_text("After offline restart", exact=True)).to_have_count(1)
                expect(peer.locator("#message-timeline")).not_to_contain_text("Remove before retry")
                expect(peer.locator("#message-timeline")).not_to_contain_text("Original follow-up draft")
                expect(peer.locator("#message-timeline")).not_to_contain_text("Original first draft")
                expect(second.locator("#message-timeline")).not_to_contain_text("After offline restart")

            reopened_process, reopened = reopen_original()
            if not phone and not restart_contact:
                expect(reopened.locator("#message-timeline").get_by_text(
                    "Started on the linked device", exact=True,
                )).to_have_count(1, timeout=20000)
            if phone:
                expect(second.locator("#message-timeline")).not_to_contain_text("From the second device")
                reopened.locator("#contacts-list").get_by_text("sailor", exact=True).click()
                for message in ("Started on the phone", "Second contact only", "For the second contact"):
                    expect(reopened.locator("#message-timeline").get_by_text(message, exact=True)).to_have_count(
                        1, timeout=20000,
                    )
                if phone.interrupt_background:
                    expect(reopened.locator("#message-timeline").get_by_text(
                        "Another pending reply", exact=True)).to_have_count(1, timeout=20000)
                expect(reopened.locator("#message-timeline")).not_to_contain_text("From the second device")
                if share_multiple:
                    send(reopened, "Second chat from desktop")
                reopened.locator("#contacts-list").get_by_text("diver", exact=True).click()
                expect(reopened.locator("#message-timeline")).not_to_contain_text("Started on the phone")
                if phone.interrupt_background:
                    expect(reopened.locator("#message-timeline")).not_to_contain_text("Another pending reply")
                expect(reopened.locator("#message-timeline")).not_to_contain_text("For the second contact")
            expected = ["While away", "From the second device"]
            if phone:
                expected.extend(["While replies are queued", "After offline restart"])
            elif not restart_contact and (not routed_request or routed_approval):
                expected.insert(1, "Before you send")
                if routed_approval:
                    for page in (peer, reopened):
                        expect(page.locator("#message-timeline")).not_to_contain_text("Unsent original")
            for message in expected:
                expect(reopened.locator("#message-timeline").get_by_text(message, exact=True)).to_have_count(
                    1, timeout=20000,
                )
                expect(peer.locator("#message-timeline").get_by_text(message, exact=True)).to_have_count(1)
            # Only the original account can identify a verified outgoing
            # copy. Both ends hold the same message ID after catch-up.
            origin = "Sent from a linked device"
            for message in expected:
                card = reopened.locator("#message-timeline .msg-card").filter(has_text=message)
                linked_reply = message in ("From the second device", "After offline restart")
                expect(card.get_by_text(origin, exact=True)).to_have_count(int(linked_reply))
            expect(peer.locator("#message-timeline").get_by_text(origin, exact=True)).to_have_count(0)
            if phone:
                expect(reopened.locator("#message-timeline")).not_to_contain_text("Remove before retry")
                expect(reopened.locator("#message-timeline")).not_to_contain_text("Original follow-up draft")
                expect(reopened.locator("#message-timeline")).not_to_contain_text("Original first draft")
            # A text sent on the original desktop can reach the linked
            # profile only through the separate history grant.
            if phone or restart_contact:
                send(reopened, "From the original desktop")
            if phone:
                if share_multiple:
                    phone.step("sync_both", peer=peer_id, other=other_id, saved_setup=group_renewal)
                    phone.restart()
                    phone.step("review_history", key=key, account=owner_id, peer=peer_id, other=other_id,
                               atSignIn=phone.repeat_check)
                else:
                    phone.step("sync", peer=peer_id)
                    # Exercise a name-only update through the original desktop.
                    # No new DM, new grant or activation of the other chat.
                    if not reopened.locator("#tab-btn-security").is_visible():
                        open_inspector(reopened)
                    reopened.locator("#tab-btn-security").click()
                    reopened.locator("#contact-name-panel > summary").click()
                    expect(reopened.locator("#contact-name-id")).to_have_text(peer_id)
                    expect(reopened.locator("#contact-name-original")).to_have_text("diver")
                    reopened.locator("#contact-name-input").fill("Dive partner")
                    reopened.locator("#contact-name-save").click()
                    expect(reopened.locator("#conv-title")).to_have_text("Dive partner")
                    expect(reopened.locator("#sec-conv-trust")).to_contain_text("Verified Shield")
                    phone.step("renamed", peer=peer_id, other=other_id)
                    phone.restart()
                    phone.step("reopen_name", key=key, account=owner_id, peer=peer_id, other=other_id)
                    reopened.locator("#contact-name-reset").click()
                    expect(reopened.locator("#conv-title")).to_have_text("diver")
                if share_multiple:
                    phone.step("combined_wait", peer=peer_id)
                    # The ordinary inbox check must already have finished.
                    time.sleep(9)
                send(reopened, "Catch up during check")
                phone.step("combined", peer=peer_id, reset_name=not share_multiple, waiting=share_multiple)
            elif restart_contact:
                view = linked.locator("#device-text-messages")
                status = linked.locator("#device-text-status")
                submit(linked, "sync_history", linked_pass, peer_id)
                expect(status).to_contain_text("History is up to date", timeout=16000)
                expect(view).to_contain_text("From the original desktop")
                send(reopened, "Catch up during check")
                submit(linked, "check_inbox", linked_pass, peer_id, sync=True)
                expect(status).to_contain_text("History is up to date", timeout=16000)
                for message in ("While away", "From the second device", "From the original desktop", "Catch up during check"):
                    expect(view.get_by_text(message, exact=True)).to_have_count(1)
                open_links(reopened)
                reopened.locator("#device-text-title").click()
                submit(reopened, "stop_history", owner_pass, peer_id)
                expect(reopened.locator("#device-text-status")).to_contain_text("Stopped sharing history")
                reopened.locator("#modal-vault [data-close-modal]").click()
                send(reopened, "After withdrawal")
                submit(linked, "sync_history", linked_pass, peer_id)
                expect(status).to_contain_text("No history update", timeout=16000)
                expect(view).not_to_contain_text("After withdrawal")
                submit(linked, "disconnect_history", linked_pass, peer_id)
                expect(status).to_contain_text("History disconnected")
                submit(linked, "sync_history", linked_pass, peer_id)
                expect(status).to_contain_text("No history shared")
                expect(view).to_contain_text("From the original desktop")
            if phone or not restart_contact:
                # Replace the active short inbox with a day grant while the
                # old chat still exists. Exercise both ways to confirm.
                if phone:
                    if group_renewal:
                        pair = dict(key=key, account=owner_id, peer=peer_id, other=other_id)
                        if keep_sharing:
                            phone.step("forget_pair", **pair)
                            phone.restart()
                        phone.step("renew_group", **pair, duration=renewal_duration, keepSharing=keep_sharing)
                    elif routed_request:
                        # No owner is listening on the first attempt. Neither
                        # request may reach this fixture as a private code.
                        reopened.close()
                        reopened_process.stop()
                        first = phone.step("send_renewal", peer=peer_id, duration=renewal_duration, keep=keep_reply)
                        self.assertEqual(set(first), {"ok", "deadline"})
                        phone.restart()
                        reopened_process, reopened = reopen_original()
                        retry = phone.step("resend_renewal", key=key, account=owner_id,
                                           peer=peer_id, deadline=first["deadline"],
                                           duration=renewal_duration, keep=keep_reply)
                        self.assertEqual(retry, first)
                    else:
                        request = phone.step("renew", peer=peer_id, duration=renewal_duration)["code"]
                    if routed_renewal:
                        # No one has approved this request. A check must
                        # time out without deleting or accepting the draft.
                        if not group_renewal:
                            phone.step("await_approval", peer=peer_id)
                        previous_pid = phone.stop_for_restart()
                    else:
                        phone.background()
                else:
                    if routed_request:
                        read_saved(peer_id)
                        choose_from_chat("Renew this inbox", "send_renewal_inbox", peer_id)
                        submit(linked, "send_renewal_inbox", linked_pass, peer_id, duration=renewal_duration)
                        expect(linked.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
                        expect(linked.locator("#device-text-output")).to_be_visible()
                    else:
                        submit(linked, "renew_inbox", linked_pass, peer_id, duration=renewal_duration)
                        expect(linked.locator("#device-text-output")).to_be_visible()
                        # A missing shared route must preserve code approval.
                        linked.locator("#device-text-action").select_option("send_renewal_inbox")
                        expect(linked.locator("#device-text-submit")).to_be_disabled()
                        expect(linked.locator("#device-text-help")).to_contain_text("No matching shared route")
                        expect(linked.locator("#device-text-output")).to_be_hidden()
                        linked.locator("#device-text-pending").get_by_role(
                            "button", name="Review private renewal code").click()
                        expect(linked.locator("#device-text-action")).to_have_value("renew_inbox")
                        expect(linked.locator("#device-text-router")).to_have_value("")
                        expect(linked.locator("#device-text-pass")).to_have_value("")
                        expect(linked.locator("#device-text-consent")).not_to_be_checked()
                        submit(linked, "renew_inbox", linked_pass, peer_id, duration=renewal_duration)
                        request = handoff(linked)
                    expect(linked.locator("#device-text-pending article")).to_have_count(1)
                    if routed_request:
                        renewing = read_saved(peer_id)
                        expect(renewing).not_to_contain_text("Reply from this device")
                        choose_from_chat("Check for confirmation", "fetch_inbox", peer_id)
                    linked.close()
                    linked_process.stop()
                open_links(reopened)
                reopened.locator("#device-text-title").click()
                if routed_request:
                    submit(reopened, "approve_renewal_inbox", owner_pass, peer_id, duration=mismatch)
                    expect(reopened.locator("#device-text-status")).to_contain_text("No matching renewal")
                    expect(reopened.locator("#device-text-input")).to_be_hidden()
                    # Keep the staged request across an original desktop
                    # restart, with no private request code available.
                    reopened.close()
                    reopened_process.stop()
                    reopened_process, reopened = reopen_original()
                    open_links(reopened)
                    reopened.locator("#device-text-title").click()
                    approval_action = "forward_renewal_inbox" if routed_approval else "approve_renewal_inbox"
                    if routed_approval:
                        if group_renewal:
                            review_received(reopened, owner_pass, other_id, approval_action, renewal_duration)
                            expect(reopened.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
                        review_received(reopened, owner_pass, peer_id, approval_action, renewal_duration)
                    else:
                        submit(reopened, approval_action, owner_pass, peer_id, duration=renewal_duration)
                else:
                    submit(reopened, "approve_inbox", owner_pass, peer_id, request, duration=renewal_duration)
                if routed_approval:
                    expect(reopened.locator("#device-text-status")).to_contain_text("Delivery unconfirmed")
                    expect(reopened.locator("#device-text-output")).to_be_visible()
                    expect(reopened.locator("#device-text-input")).to_be_hidden()
                else:
                    replacement = handoff(reopened)
                reopened.close()
                reopened_process.stop()
                open_links(peer)
                if not peer.locator("#device-text[open]").count():
                    peer.locator("#device-text-title").click()
                if routed_renewal:
                    if routed_approval:
                        # Never read the fallback code. Refuse the wrong
                        # duration and keep the approval across a restart.
                        submit(peer, "accept_received_inbox", peer_pass, owner_id, duration=mismatch)
                        expect(peer.locator("#device-text-status")).to_contain_text("No matching renewal ready")
                        expect(peer.locator("#device-text-input")).to_be_hidden()
                        expect(peer.locator("#device-text-output")).to_be_hidden()
                        peer.close()
                        contact_process.stop()
                        peer = reopen_contact()
                        open_links(peer)
                        peer.locator("#device-text-title").click()
                        review_received(peer, peer_pass, owner_id, "accept_received_inbox", renewal_duration)
                    else:
                        submit(peer, "deliver_inbox", peer_pass, owner_id, replacement, duration=renewal_duration)
                    expect(peer.locator("#device-text-status")).to_contain_text("Renewal accepted")
                    expect(peer.locator("#device-text-output")).to_be_visible()
                else:
                    submit(peer, "replace_inbox", peer_pass, owner_id, replacement, duration=renewal_duration)
                    handoff(peer)  # Lose the first confirmation and recover it.
                    submit(peer, "replace_inbox", peer_pass, owner_id, replacement, duration=renewal_duration)
                    confirmation = handoff(peer)
                    if notice_qr:
                        confirmation_images = notice_images(peer, confirmation, "Scan renewal confirmation")
                peer.locator("#modal-vault [data-close-modal]").click()
                if group_renewal:
                    open_links(second)
                    if not second.locator("#device-text[open]").count():
                        second.locator("#device-text-title").click()
                    review_received(second, peer_pass, owner_id, "accept_received_inbox", renewal_duration)
                    expect(second.locator("#device-text-status")).to_contain_text("Renewal accepted")
                    second.locator("#modal-vault [data-close-modal]").click()
                    send(second, "Second inbox renewed")
                if routed_renewal:
                    # A real text supersedes the setup signal. It must not
                    # displace the confirmation or be lost while listening.
                    send(peer, "After renewal")
                    if miss_signals:
                        peer.close()
                        contact_process.stop()
                        peer = reopen_contact()
                        retry_signal(peer, True)
                if phone:
                    identity = dict(key=key, account=owner_id, peer=peer_id, other=other_id)
                    if routed_renewal:
                        # The phone was stopped for approval, acceptance and
                        # enqueue. Never give the driver a confirmation code.
                        phone.resume_after_stop(previous_pid)
                        if group_renewal:
                            if router_image:
                                phone.step("review_pair", **identity)
                                phone.step("fetch_group", qr=router_image, **identity)
                            else:
                                phone.step("fetch_group", **identity)
                        else:
                            phone.step("fetch_renewal", keep=keep_reply, **identity)
                            if miss_signals:
                                phone.step("hold_renewed", peer=peer_id)
                                expect(peer.locator("#message-timeline")).not_to_contain_text("Kept across renewal")
                    else:
                        if notice_qr:
                            phone.step("prepare_finish", **identity)
                            phone.step("finish", qr=confirmation_images, expected=confirmation, **identity)
                        else:
                            phone.step("finish", copy=confirmation, **identity)
                else:
                    # Resume after both the original and the linked app have
                    # stopped. The reminder never supplies authority itself.
                    _, linked = launch("linked")
                    linked.set_viewport_size({"width": 375, "height": 812})
                    expect(linked.locator("#gate-vault-discovery")).to_contain_text("Saved device link found")
                    expect(linked.locator("#link-password")).to_be_visible()
                    linked.locator("#link-password").fill(linked_pass)
                    linked.locator("#link-resume").click()
                    expect(linked.locator("#link-new-status")).to_contain_text("pending renewal")
                    linked.locator("#device-text-title").click()
                    pending = linked.locator("#device-text-pending")
                    expect(pending.locator("code")).to_have_text(peer_id)
                    self.assertTrue(pending.evaluate("el => el.scrollWidth <= el.clientWidth"))
                    label = "Check for confirmation" if routed_renewal else "Finish renewal"
                    pending.get_by_role("button", name=label).click()
                    expect(linked.locator("#device-text-action")).to_have_value(
                        "fetch_inbox" if routed_renewal else "finish_inbox",
                    )
                    expect(linked.locator("#device-text-contact")).to_have_value(peer_id)
                    for field in ("router", "pass", "input"):
                        expect(linked.locator("#device-text-" + field)).to_have_value("")
                    expect(linked.locator("#device-text-consent")).not_to_be_checked()
                    linked.locator("#device-text-router").fill(spec)
                    if routed_renewal:
                        expect(linked.locator("#device-text-input")).to_be_hidden()
                    else:
                        linked.locator("#device-text-input").fill(confirmation)
                    linked.locator("#device-text-pass").fill(linked_pass)
                    linked.locator("#device-text-consent").check()
                    linked.locator("#device-text-submit").click()
                    expect(linked.locator("#device-text-status")).to_contain_text("Renewal confirmed", timeout=16000)
                    expect(pending.locator("article")).to_have_count(0)
                if not routed_renewal:
                    send(peer, "After renewal")
                if phone:
                    if group_renewal:
                        phone.step("renewed_group", peer=peer_id, other=other_id, key=key, account=owner_id,
                                   keepSharing=keep_sharing)
                    else:
                        phone.step("renewed", peer=peer_id, keep=keep_reply)
                    if keep_reply:
                        expect(peer.locator("#message-timeline").get_by_text(
                            "Kept across renewal", exact=True)).to_have_count(1)
                        expect(second.locator("#message-timeline")).not_to_contain_text("Kept across renewal")
                    if phone.background_inbox and not share_multiple:
                        # The confirmed reply requests the single-chat schedule.
                        lab_queue = phone.background_reviewed_reply and not phone.camera
                        if lab_queue:
                            # Discard the foreground address and all form state.
                            # Reopen the held reply again after a second cold start.
                            phone.restart()
                            phone.step("lab_draft", key=key, account=owner_id, peer=peer_id, other=other_id)
                            expect(peer.locator("#message-timeline")).not_to_contain_text("Renewed reply")
                            phone.restart()
                        elif phone.camera:
                            phone.step("prepare_reply_scan", peer=peer_id)
                        phone.step("schedule", peer=peer_id, afterReply=True, qr=router_image,
                                   labQueue=lab_queue, key=key, account=owner_id)
                    else:
                        phone.step("respond", peer=peer_id)
                else:
                    submit(linked, "check_inbox", linked_pass, peer_id)
                    for message in ("While away", "From the second device", "After renewal"):
                        expect(linked.locator("#device-text-messages").get_by_text(message, exact=True)).to_have_count(
                            1, timeout=16000,
                        )
                    submit(linked, "reply_inbox", linked_pass, peer_id, "Renewed reply")
                    expect(linked.locator("#device-text-status")).to_contain_text("Reply delivered", timeout=16000)
                expect(peer.locator("#message-timeline").get_by_text("Renewed reply", exact=True)).to_have_count(1)
            if phone:
                if phone.background_inbox:
                    another = other_id if share_multiple else None
                    if another and phone.background_second_only:
                        phone.step("hold_before_schedule", peer=peer_id, other=another)
                        phone.restart()
                        phone.step("schedule", key=key, account=owner_id, peer=peer_id, other=another)
                    elif another:
                        phone.step("draft_before_pin", peer=peer_id)
                        phone.step("schedule", peer=peer_id, other=another, draftPin=True)
                    send(peer, "While the phone was closed")
                    for message in phone.extra_texts:
                        send(peer, message)
                    if another:
                        send(second, "Second sealed copy")
                    def review_receipts(returned, *, second_only=False):
                        # Check each sender's linked delivery queue before any
                        # ordinary inbox check or restart of the original app.
                        for sender in (peer, second):
                            destination = review_destinations(sender)
                            expect(destination).to_have_count(1)
                            self.assertTrue(destination.locator("code").inner_text() == key)
                            cleared = returned or (second_only and sender is second)
                            expect(destination).to_contain_text(
                                "No pending texts" if cleared else re.compile(r"[1-9]\d* texts? pending"))
                            sender.locator("#modal-vault [data-close-modal]").click()
                            expect(sender.locator("#message-timeline")).not_to_contain_text(
                                "Held during background checks")
                        print("Checking second receipt only" if second_only else
                              "Checking both receipts returned" if returned else "Checking both receipts pending",
                              flush=True)

                    def after_alert():
                        # Contact order is not fixed. Only the surviving inbox
                        # may receive its later text before the phone reopens.
                        send(peer, "After the first alert")
                        if another:
                            send(second, "Second chat after the alert")

                    phone.reopen_sealed_copy(
                        key, owner_id, peer_id, another, after_alert=after_alert,
                        review_receipts=review_receipts if another and not phone.background_second_only else None,
                    )
                    if another:
                        for sender in (peer, second):
                            expect(sender.locator("#message-timeline")).not_to_contain_text("Held during background checks")
                reopened_process, reopened = reopen_original()
                exchanges = ["While away", "From the second device", "After renewal", "Renewed reply"]
                if keep_reply:
                    exchanges.append("Kept across renewal")
                if group_renewal:
                    expect(reopened.locator("#message-timeline")).not_to_contain_text("Second inbox renewed")
                    reopened.locator("#contacts-list").get_by_text("sailor", exact=True).click()
                    expect(reopened.locator("#message-timeline").get_by_text(
                        "Second inbox renewed", exact=True)).to_have_count(1, timeout=20000)
                    expect(reopened.locator("#message-timeline")).not_to_contain_text("Renewed reply")
                    reopened.locator("#contacts-list").get_by_text("diver", exact=True).click()
                    notice = stop_destination(second)
                    second.locator("#modal-vault [data-close-modal]").click()
                    phone.step("stop_inbox", peer=peer_id, other=other_id, notice=notice)
                    phone.restart()
                    phone.step("stopped_inbox", key=key, account=owner_id, peer=peer_id, other=other_id)
                if notice_qr:
                    notice = stop_destination(second)
                    images = notice_images(second, notice, "Scan stop notice")
                    second.locator("#modal-vault [data-close-modal]").click()
                    phone.step("prepare_stop", peer=peer_id)
                    # Scan into the wrong inbox first. The vault must reject
                    # the notice before the contact changes and we scan again.
                    phone.step("wrong_stop", peer=peer_id, other=other_id, qr=images, expected=notice)
                    phone.step("scan_stop", peer=other_id, qr=images, expected=notice)
                    phone.restart()
                    phone.step("stopped_inbox", key=key, account=owner_id, peer=peer_id, other=other_id,
                               privateNotice=True)
                if phone.background_inbox:
                    exchanges.append("While the phone was closed")
                    exchanges.extend(phone.extra_texts)
                    if phone.repeat_check:
                        exchanges.append("After the first alert")
                for message in exchanges:
                    expect(reopened.locator("#message-timeline").get_by_text(message, exact=True)).to_have_count(
                        1, timeout=20000,
                    )
                if phone.background_inbox and phone.extra_texts:
                    expected = ["While the phone was closed", *phone.extra_texts]
                    texts = reopened.locator("#message-timeline .msg-body").all_text_contents()
                    self.assertTrue([text for text in texts if text in expected] == expected,
                                    "Expected one copy of each locked text in order on the desktop")
                if phone.background_inbox and share_multiple:
                    expect(reopened.locator("#message-timeline")).not_to_contain_text("Held during background checks")
                    expect(reopened.locator("#message-timeline")).not_to_contain_text("Second sealed copy")
                    if phone.repeat_check:
                        expect(reopened.locator("#message-timeline")).not_to_contain_text("Second chat after the alert")
                    reopened.locator("#contacts-list").get_by_text("sailor", exact=True).click()
                    expect(reopened.locator("#message-timeline")).not_to_contain_text("Held during background checks")
                    expect(reopened.locator("#message-timeline").get_by_text(
                        "Second sealed copy", exact=True)).to_have_count(1, timeout=20000)
                    if phone.repeat_check:
                        expect(reopened.locator("#message-timeline").get_by_text(
                            "Second chat after the alert", exact=True)).to_have_count(1, timeout=20000)
                        expect(reopened.locator("#message-timeline")).not_to_contain_text("After the first alert")
                    expect(reopened.locator("#message-timeline")).not_to_contain_text("While the phone was closed")
                    reopened.locator("#contacts-list").get_by_text("diver", exact=True).click()
                    print("Checking both owner chats passed", flush=True)
                if not share_multiple and not phone.background_inbox:
                    # Fill exactly one local page after the small conversation.
                    # The phone can then prove the boundary without rechecking the inbox.
                    for index in range(50):
                        api(reopened, f"dms/{peer_id}/send", {"body": f"Saved text {index:02d}"})
                    phone.step("saved_pages", peer=peer_id)
                if expire_reply:
                    second.close()
                    second_process.stop()
                    reopened.close()
                    reopened_process.stop()
                    phone.step("queue_expiry", peer=other_id, review=review_expiry)
                    print("Waiting for the second inbox to expire with a pending reply", flush=True)
                    if review_expiry:
                        phone.back()
                        phone.step("edit_back")
                        phone.back()
                        phone.step("edit_kept", peer=other_id)
                        # The driver socket times out after 90 seconds. Check
                        # the visible draft without renewing the inbox.
                        checked_warning = False
                        while second_deadline - time.monotonic() > 60:
                            time.sleep(45)
                            # Allow for the offset between the signed grant
                            # and the time its request reached the driver.
                            remaining = second_deadline - time.monotonic()
                            warning = 60 < remaining < 270
                            phone.step("review_open", warning=warning, peer=other_id)
                            checked_warning |= warning
                        self.assertTrue(checked_warning, "No draft warning check before expiry")
                        time.sleep(max(0, second_deadline - time.monotonic()))
                        phone.step("review_cleared")
                        previous = phone.stop_for_restart()
                    else:
                        previous = phone.stop_for_restart()
                        time.sleep(max(0, second_deadline - time.monotonic()))
                    _, reopened = reopen_original()
                    phone.resume_after_stop(previous)
                    phone.step("expired_reply", key=key, account=owner_id, peer=other_id, other=peer_id)
                open_links(reopened)
                reopened.locator("#link-roster button").click()
                self.assertTrue(reopened.locator("#link-revoke-id").inner_text() == key)
                reopened.locator("#link-revoke-password").fill(owner_pass)
                reopened.locator("#link-revoke-submit").click()
                expect(reopened.locator("#link-owner-status")).to_contain_text("Revoked on this account")
                if share_multiple:
                    # No notice or QR goes to the phone until the sync locks it.
                    phone.step("sync_lock", peer=peer_id, key=key)
                phone.step("revoke", notice=reopened.locator("#link-approval-code").input_value(),
                           qr=desktop_qr(reopened))
                phone.background()
                phone.step("revoked", key=key)
            browser.close()

    def test_reconnect_to_original_vault_from_a_fresh_browser(self) -> None:
        """Only the trusted host retains the vault. No account state is copied."""
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError as exc:
            self.skipTest(f"Python playwright package is unavailable: {exc}")

        passphrase = "disposable vault fixture"
        incorrect = "wrong disposable passphrase"

        def start_and_pair(browser, name):
            profile = self.temp_dir / name
            launcher = self._spawn([
                str(locate_wbg_binary("wobbegong")), "--data-dir", str(profile),
                "--ui-port", "0", "--offline", "--headless",
            ])
            launcher.wait_for_regex(r"Wobbegong E2EE ready at http://127\.0\.0\.1:\d+/")
            page = pair(browser, name)
            expect(page.locator("#gate-vault-discovery")).not_to_have_text("Checking for a vault…")
            return launcher, page

        def pair(browser, name, *, replace=False):
            profile = self.temp_dir / name
            cli = [str(locate_wbg_binary("wbg")), "--data-dir", str(profile), "ui"]
            url = subprocess.check_output([*cli, "url"], text=True, timeout=10).strip()
            page = browser.new_page(viewport=VIEWPORT)
            page.set_default_timeout(7000)
            page.goto(url)
            if replace:
                preview = subprocess.run([*cli, "replace-browser"], capture_output=True,
                                         text=True, timeout=10)
                self.assertNotEqual(preview.returncode, 0)
                self.assertIn("--revoke-all", preview.stderr)
                self.assertFalse(preview.stdout.strip())
                issued = subprocess.run([*cli, "replace-browser", "--revoke-all"],
                                        capture_output=True, text=True, timeout=10, check=True)
                self.assertIn("Browser sessions revoked: 1", issued.stderr)
                code = issued.stdout.strip()
            else:
                code = subprocess.check_output([*cli, "access-code"], text=True, timeout=10).strip()
            self.assertTrue(bool(re.fullmatch("[0-9a-fA-F]{64}", code)))
            page.get_by_label("Browser access code").fill(code)
            page.get_by_role("button", name="Connect browser").click()
            return page

        def api(page, endpoint, data=None):
            headers = {
                "X-Wbg-Ui-Request": "1",
                "X-Wbg-Ui-Session": page.evaluate("sessionStorage.getItem('wbg-paired-origin')"),
            }
            response = page.request.fetch(
                page.url + "api/v1/" + endpoint, method="GET" if data is None else "POST",
                headers=headers, data=data,
            )
            self.assertEqual(response.status, 200, endpoint)
            return response.json()

        def create(page, name):
            page.locator('[data-gate-tab="create"]').click()
            page.locator("#gate-create-alias").fill(name)
            page.locator("#gate-create-passphrase").fill(passphrase)
            page.locator("#gate-create-button").click()
            expect(page.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")
            return api(page, "status")

        opts = {"executable_path": path} if (path := locate_chromium_executable()) else {}
        with sync_playwright() as pw:
            browser = pw.chromium.launch(**opts)
            host, source = start_and_pair(browser, "source")
            source.locator("#gate-recover-access").click()
            expect(source.locator("#recovery-files")).to_have_attribute("open", "")
            recovery = source.get_by_role("dialog", name="Recover access")
            close = recovery.locator("[data-close-modal]")
            expect(close).to_be_focused()
            source.keyboard.press("Shift+Tab")
            expect(recovery.locator("#recovery-lost summary")).to_be_focused()
            source.keyboard.press("Tab")
            expect(close).to_be_focused()
            source.locator("#gate-create-button").evaluate("button => button.focus()")
            expect(close).to_be_focused()
            source.keyboard.press("Escape")
            expect(source.locator("#gate-recover-access")).to_be_focused()
            original = create(source, "pilot")
            peer, contact = start_and_pair(browser, "contact")
            other = create(contact, "diver")
            api(source, "peers/connect", {"addr": other["listen_addr"], "relay": False})
            api(contact, "peers/connect", {"addr": original["listen_addr"], "relay": False})
            invite = api(source, "invites/create", {})["invite_code"]
            api(contact, "invites/accept", {"invite_code": invite, "alias": "pilot"})
            contact.locator("#contacts-list").get_by_text("pilot", exact=True).click()
            message = "This saved message must survive a fresh browser."
            contact.locator("#compose-input").fill(message)
            contact.locator("#btn-send-message").click()
            source.locator("#contacts-list").get_by_text("diver", exact=True).click()
            expect(source.locator("#message-timeline")).to_contain_text(message)

            source.evaluate("""() => {
                window.warningCopies = [];
                Object.defineProperty(navigator, "clipboard", {
                    value: { writeText: async text => { window.warningCopies.push(text); } }
                });
            }""")
            warning = source.locator("#recovery-warning summary")
            people = source.locator("#recovery-warning-contacts")
            progress = source.locator("#recovery-warning-progress")
            open_settings(source)
            source.locator("#vault-recover-access").click()
            warning.click()
            expect(source.locator("#recovery-warning-list")).to_be_hidden()
            expect(people).to_be_empty()
            source.keyboard.press("Escape")
            source.locator("#btn-verify-contact").click()
            source.locator("#verify-safety-input").fill(api(contact, "contacts")["contacts"][0]["safety_code"])
            source.locator("#verify-code-submit").click()
            expect(source.locator("#btn-verify-contact")).to_have_text("✓ Verified")

            # A separate browser pairing shares the open vault, never the source cookie.
            observer = pair(browser, "source")
            expect(observer.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")
            observed = api(observer, "status")
            self.assertTrue(observed["browser_session_id"] != original["browser_session_id"])
            self.assertTrue(observed["account"]["account_id"] == original["account"]["account_id"])
            observer.locator("#contacts-list").get_by_text("diver", exact=True).click()
            open_settings(source)
            field = source.locator("#modal-unlock-passphrase")
            feedback = source.locator("#vault-passphrase-status")
            for attempt, code, result in (
                (incorrect, 403, "Incorrect passphrase"),
                (passphrase, 200, "Passphrase verified"),
            ):
                field.fill(attempt)
                with source.expect_response("**/api/v1/account/check-passphrase") as checked:
                    source.locator("#btn-modal-unlock").click()
                self.assertEqual(checked.value.status, code)
                expect(feedback).to_contain_text(result)
                self.assertTrue(field.evaluate("input => !input.value"))
                for page, before in ((source, original), (observer, observed), (contact, other)):
                    current = api(page, "status")
                    self.assertTrue(current["unlocked"])
                    self.assertTrue(current["browser_session_id"] == before["browser_session_id"])
                    self.assertEqual(current["vault_lock_generation"], before["vault_lock_generation"])
                    self.assertTrue(current["account"]["account_id"] == before["account"]["account_id"])
                    expect(page.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")
                    expect(page.locator("#message-timeline .msg-body")).to_have_count(1)

            field.fill(passphrase)
            source.locator("#modal-vault [data-close-modal]").click()
            self.assertTrue(field.evaluate("input => !input.value"))
            open_settings(source)
            expect(feedback).to_be_empty()
            source.locator("#vault-recover-access").click()
            expect(source.locator("#recovery-status")).to_contain_text("before locking")
            warning.click()
            peer_id = other["account"]["account_id"]
            expect(people.locator("bdi")).to_have_text("diver")
            self.assertTrue(people.locator("span").inner_text() == peer_id[:13] + "…" + peer_id[-6:])
            self.assertEqual(source.evaluate("warningCopies.length"), 0)
            source.locator("#copy-recovery-warning").click()
            text = source.locator("#recovery-warning-text").inner_text().strip()
            self.assertTrue(text.startswith("Someone else may have used my Wobbegong account."))
            self.assertFalse(any(part in text for part in ("diver", "pilot", "WBG0:", peer_id, message)))
            self.assertTrue(source.evaluate("warningCopies") == [text])
            expect(progress).to_have_text("0 of 1 marked as warned.")
            people.get_by_role("checkbox").check()
            expect(progress).to_have_text("1 of 1 marked as warned.")
            api(source, "contacts/dm-blocks", {"contact_id": peer_id, "blocked": True})
            expect(people).to_be_empty()
            expect(source.locator("#recovery-warning-list")).to_be_hidden()
            api(source, "contacts/dm-blocks", {"contact_id": peer_id, "blocked": False})
            expect(progress).to_have_text("0 of 1 marked as warned.")
            people.get_by_role("checkbox").check()
            warning.click()
            expect(people).to_be_empty()
            expect(progress).to_be_empty()
            warning.click()
            expect(progress).to_have_text("0 of 1 marked as warned.")
            people.get_by_role("checkbox").check()
            open_settings(observer)
            observer.locator("#vault-recover-access").click()
            observer.locator("#recovery-warning summary").click()
            expect(observer.locator("#recovery-warning-progress")).to_have_text("0 of 1 marked as warned.")
            source.keyboard.press("Escape")
            expect(people).to_be_empty()
            expect(progress).to_be_empty()
            expect(source.locator("#btn-footer-vault")).to_be_focused()
            source.locator("#btn-quick-lock").click()
            expect(source.locator("#vault-status-label")).to_have_text("Vault Locked")
            expect(observer.locator("#vault-status-label")).to_have_text("Vault Locked")
            expect(observer.locator("#recovery-warning-contacts")).to_be_empty()
            expect(observer.locator("#recovery-warning-progress")).to_be_empty()
            observer.close()
            source.close()
            contact.close()
            peer.stop()
            host.stop()

            # No browser storage, active peer, copied database or reused pairing proof.
            _, fresh = start_and_pair(browser, "source")
            expect(fresh.locator("#gate-unlock-button")).to_be_enabled()
            expect(fresh.locator("#gate-create-button")).to_be_disabled()
            self.assertIsNone(api(fresh, "status").get("account"))
            fresh.locator("#gate-unlock-passphrase").fill(incorrect)
            fresh.locator("#gate-unlock-button").click()
            expect(fresh.locator("#gate-vault-discovery")).to_contain_text("could not be unlocked")
            fresh.locator("#gate-recover-access").click()
            expect(fresh.locator("#recovery-lost")).to_have_attribute("open", "")
            expect(fresh.locator("#recovery-lost")).to_contain_text("no passphrase reset")
            fresh.locator("#recovery-warning summary").click()
            expect(fresh.locator("#copy-recovery-warning")).to_be_visible()
            expect(fresh.locator("#recovery-warning-list")).to_be_hidden()
            expect(fresh.locator("#recovery-warning-contacts")).to_be_empty()
            fresh.keyboard.press("Escape")
            self.assertIsNone(api(fresh, "status").get("account"))
            fresh.locator("#gate-unlock-passphrase").fill(passphrase)
            fresh.locator("#gate-unlock-button").click()
            expect(fresh.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")
            self.assertEqual(api(fresh, "status")["account"]["account_id"], original["account"]["account_id"])
            fresh.locator("#contacts-list").get_by_text("diver", exact=True).click()
            expect(fresh.locator("#message-timeline .msg-body")).to_have_text([message])
            replacement = pair(browser, "source", replace=True)
            expect(replacement.locator("#gate-unlock-button")).to_be_enabled()
            self.assertIsNone(api(replacement, "status").get("account"))
            fresh.reload()
            expect(fresh.get_by_label("Browser access code")).to_be_visible()
            replacement.locator("#gate-unlock-passphrase").fill(passphrase)
            replacement.locator("#gate-unlock-button").click()
            expect(replacement.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")
            self.assertEqual(api(replacement, "status")["account"]["account_id"],
                             original["account"]["account_id"])
            replacement.locator("#contacts-list").get_by_text("diver", exact=True).click()
            expect(replacement.locator("#message-timeline .msg-body")).to_have_text([message])
            browser.close()

    def test_consent_loads_isolated_youtube_player(self) -> None:
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError as exc:
            self.skipTest(f"Python playwright package is unavailable: {exc}")

        desktop = str(locate_wbg_binary("wobbegong"))
        launcher = self._spawn([
            desktop, "--data-dir", str(self.temp_dir / "vault"),
            "--ui-port", "0", "--offline", "--headless",
        ])
        peer = self._spawn([
            desktop, "--data-dir", str(self.temp_dir / "peer"),
            "--ui-port", "0", "--offline", "--headless",
        ])
        url = launcher.wait_for_regex(
            r"Wobbegong E2EE ready at (http://127\.0\.0\.1:\d+/)"
        ).group(1)
        peer_url = peer.wait_for_regex(
            r"Wobbegong E2EE ready at (http://127\.0\.0\.1:\d+/)"
        ).group(1)
        launch_kwargs = {"headless": True}
        if chromium := locate_chromium_executable():
            launch_kwargs["executable_path"] = chromium
        with sync_playwright() as pw:
            browser = pw.chromium.launch(**launch_kwargs)
            page = browser.new_page()
            page.set_default_timeout(8000)
            page.add_init_script("""
                if (window === window.top) {
                    const revoke = URL.revokeObjectURL.bind(URL);
                    window.fixtureRevokedUrls = new Set();
                    URL.revokeObjectURL = url => { window.fixtureRevokedUrls.add(url); revoke(url); };
                    // Interrupt only the live event stream. Hold its replacement until
                    // the test has observed the paused player and disconnected status.
                    const fetch = window.fetch.bind(window);
                    let reconnect;
                    window.fetch = async (url, init) => {
                        if (url !== "/api/v1/events") return fetch(url, init);
                        if (reconnect) await reconnect;
                        const stream = new AbortController();
                        window.fixtureDisconnectEvents = () => {
                            reconnect = new Promise(resolve => { window.fixtureReconnectEvents = resolve; });
                            stream.abort();
                        };
                        return fetch(url, {...init, signal: AbortSignal.any([init.signal, stream.signal])});
                    };
                    const start = window.setInterval.bind(window);
                    const stop = window.clearInterval.bind(window);
                    let watchTimer;
                    window.setInterval = (callback, delay, ...args) => {
                        const id = start(callback, delay, ...args);
                        if (delay === 8000) {
                            watchTimer = id;
                            window.fixtureRefreshPlayback = callback;
                        }
                        return id;
                    };
                    window.clearInterval = (id) => {
                        if (id === watchTimer) window.fixtureRefreshPlayback = null;
                        stop(id);
                    };
                }
            """)
            metadata_requests = []
            provider_requests = []
            copy_requests = []
            # Six seconds of locally generated silent green VP8 video, 32x18 at 4 fps.
            clip = zlib.decompress(base64.b64decode(
                b"eJyTcr2/eL5TWyOj03cg/tTI4vS5kcOpqaU8NSnXqb2Ryam1kUkiuCGdkQEEWEUFfWeX7PLd3R28ukXUc2Va8JrG"
                b"hRCeWMi6bCDvmO/uHiBPKORwevCaJkYlCFcmeDdQsoll4RuIOQyRDLQCIFct0Lq+sZnfycG3ocUnsSwt3BFMuXR2"
                b"OGwvACsCOfb6Oqhb/K43MhYf7YDqZ5zTyKC0dU5zaV5KRyNDW2tYfFiARXMjo/Lj5ha+Z5saHkzY0Kiwq1FoViNT"
                b"6IaW0J2NjKHvGhlg/mJiYAB5/UJx8dnkA93JCFPTT8xwXdzu6ufs7+Ia5NLeDXRQskJOZlJZQUX6iYWuiztcQoMc"
                b"Qzz9/VzaJxsYWIGQmZ4BDDDIO28rdbr2vJFh8d5GBoYGAWaGuYxaCgxCDAzuHK2tHa0tHUxMTKWrmH8w/2LiiOTZ"
                b"y/Dvb97n/4+2tkce/d91///llI/hPf9fdjMsntrI8IthIyMDq8AaBgkGiQj9LwwcBSBhxi9YhZneYRHe28j8giI3"
                b"sDzCahnrHazCbNewuoH9AkVu4DiF1TLOI1iFufZhdQP3DorcwLMJq2W8a7AK8y3D6gb+BRS5QWAWVssEp2AVFurD"
                b"6gbhDvLdAErbJ583iTSBEicDVltJSLOgoub97v7NjQzbu4BF2scmxvIPjcy7J2xuYn6BJNK+e+LmJvYL27thIk2M"
                b"3CAh7h3IQv0gIf4FSEJMwiAh4Q5koekA8jTRsw=="
            ))
            video_id = "M7lc1UVf-VE"
            ready_event = "options.events.onReady({target: player});"
            player_events = ready_event

            def unexpected_metadata_request(route):
                metadata_requests.append(route.request.method)
                route.abort()

            def provider_request(route):
                provider_requests.append((route.request.url, route.request.headers.get("referer")))
                if route.request.url == "https://www.youtube.com/iframe_api":
                    route.fulfill(content_type="application/javascript", body=f"""
                        window.YT = {{ Player: function (_frame, options) {{
                            let position = 0;
                            let state = -1;
                            window.fixtureCalls = [];
                            const player = {{
                                getVideoUrl: () => "https://www.youtube.com/watch?v={video_id}",
                                getPlayerState: () => state,
                                getCurrentTime: () => position,
                                getDuration: () => 120,
                                getPlaybackRate: () => 1,
                                pauseVideo: () => {{
                                    window.fixtureCalls.push("pause");
                                    state = 2;
                                    document.documentElement.dataset.fixtureState = "paused";
                                }},
                                seekTo: (value) => {{
                                    position = value;
                                    window.fixtureCalls.push("seek");
                                    document.documentElement.dataset.fixturePositionMs = Math.round(value * 1000);
                                }},
                                playVideo: () => {{
                                    window.fixtureCalls.push("play");
                                    state = 1;
                                    document.documentElement.dataset.fixtureState = "playing";
                                }},
                            }};
                            window.fixtureLocalPlay = () => {{
                                state = 1;
                                options.events.onStateChange({{data: state}});
                            }};
                            window.fixtureLocalPause = (value) => {{
                                position = value;
                                state = 2;
                                options.events.onStateChange({{data: state}});
                            }};
                            window.fixtureLocalSeek = (value) => {{ position = value; }};
                            {player_events}
                        }}}};
                        window.onYouTubeIframeAPIReady();
                    """)
                else:
                    route.fulfill(content_type="text/html", body="<title>Provider fixture</title>")

            def desktop_status(route):
                response = route.fetch()
                route.fulfill(response=response, json={**response.json(), "desktop_video_download": True,
                                                        "desktop_gif_download": True, "offline_launch": False})

            def copy_video(route):
                copy_requests.append((route.request.method, route.request.post_data_json))
                route.fulfill(content_type="video/webm", body=clip)

            def mock_youtube(view):
                view.route("**/api/v1/desktop/video", copy_video)
                view.route("**/api/v1/media/youtube/check", unexpected_metadata_request)
                view.route("https://www.googleapis.com/youtube/**", unexpected_metadata_request)
                view.route("https://www.youtube.com/iframe_api", provider_request)
                view.route("https://www.youtube-nocookie.com/embed/**", provider_request)

            mock_youtube(page)

            def issue_browser_code(profile):
                return subprocess.check_output(
                    [str(locate_wbg_binary("wbg")), "--data-dir", str(self.temp_dir / profile),
                     "ui", "access-code"],
                    text=True, timeout=10,
                ).strip()

            origin_proof = {}

            def local_api(base, path, data=None):
                headers = {"X-Wbg-Ui-Request": "1", "X-Wbg-Ui-Session": origin_proof[base]}
                if data is None:
                    response = page.request.get(base + "api/v1/" + path, headers=headers)
                else:
                    response = page.request.post(base + "api/v1/" + path, headers=headers, data=data)
                self.assertEqual(response.status, 200, path)
                return response.json()

            page.goto(url, wait_until="domcontentloaded")
            page.get_by_label("Browser access code").fill(issue_browser_code("vault"))
            with page.expect_response(lambda response: response.url == url
                                      and response.request.method == "GET") as paired:
                page.get_by_role("button", name="Connect browser").click()
            response = paired.value
            player_origin = page.locator('meta[name="wbg-youtube-origin"]').get_attribute("content")
            self.assertNotEqual(player_origin, url.rstrip("/"))
            self.assertIn("frame-src " + player_origin, response.headers["content-security-policy"])
            self.assertEqual(response.headers["referrer-policy"], "no-referrer")
            self.assertEqual(page.request.get(player_origin + "/api/v1/status").status, 404)
            page.locator('[data-gate-tab="create"]').click()
            page.locator("#gate-create-alias").fill("viewer")
            page.locator("#gate-create-passphrase").fill("youtube-test-vault-passphrase")
            page.locator('#gate-create-form button[type="submit"]').click()
            expect(page.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")

            peer_pairing = page.request.post(
                peer_url + "pair", headers={"Origin": peer_url.rstrip("/")},
                form={"code": issue_browser_code("peer")}, max_redirects=0,
            )
            self.assertEqual(peer_pairing.status, 200)
            origin_proof[url] = page.evaluate("sessionStorage.getItem('wbg-paired-origin')")
            origin_proof[peer_url] = re.search(
                r'name="wbg-origin-proof" content="([a-f0-9]{64})"', peer_pairing.text()
            )[1]
            local_api(peer_url, "account/create", {
                "alias": "watch-host", "passphrase": "youtube-host-test-passphrase",
            })
            viewer = local_api(url, "status")
            host = local_api(peer_url, "status")
            local_api(url, "peers/connect", {"addr": host["listen_addr"], "relay": False})
            local_api(peer_url, "peers/connect", {"addr": viewer["listen_addr"], "relay": False})
            invite = local_api(url, "invites/create", {})["invite_code"]
            local_api(peer_url, "invites/accept", {"invite_code": invite, "alias": "viewer"})
            page.locator("#contacts-list").get_by_text("watch-host", exact=True).click()

            page.locator("#compose-input").fill(f"https://youtu.be/{video_id}?si=discard")
            page.get_by_role("button", name="YouTube options").click()
            status = page.locator("#youtube-player-status")
            load = page.get_by_role("button", name="Load YouTube player")
            player = page.locator("#youtube-player-view iframe")
            expect(load).to_be_visible()
            expect(player).to_have_count(0)
            self.assertEqual(provider_requests, [])

            load.click()
            expect(status).to_contain_text("YouTube player loaded")
            expect(player).to_be_visible()
            expect(page.frame_locator("#youtube-player-view iframe").locator("iframe")).to_be_visible()
            self.assertEqual(metadata_requests, [])
            self.assertEqual(len(provider_requests), 2)
            for _, referrer in provider_requests:
                self.assertEqual(referrer, player_origin + "/")
            embed_url = provider_requests[1][0]
            self.assertIn("youtube-nocookie.com/embed/" + video_id, embed_url)
            self.assertIn("autoplay=0", embed_url)
            self.assertNotIn("discard", embed_url)
            self.assertNotIn(url, embed_url)

            page.get_by_role("button", name="Unload player").click()
            expect(player).to_have_count(0)
            player_events = "options.events.onError({data: 153});"
            load.click()
            expect(status).to_contain_text("did not accept this player’s referrer")
            expect(status).to_contain_text("Open local copy")
            expect(player).to_have_count(0)
            player_events = ready_event
            page.keyboard.press("Escape")
            page.locator("#compose-input").fill("")

            viewer_id = viewer["account"]["account_id"]
            peer_dm = "dms/" + quote(viewer_id, safe="")
            video_url = f"https://youtu.be/{video_id}"

            def watch_together(view):
                before = len(provider_requests)
                view.locator("#message-timeline .youtube-watch-together").click()
                consent = view.locator("#youtube-inline #btn-load-youtube")
                expect(consent).to_be_visible()
                expect(view.locator("#modal-backdrop")).to_be_hidden()
                expect(view.locator("#youtube-player-view iframe")).to_have_count(0)
                self.assertEqual(len(provider_requests), before)
                consent.click()
                expect(view.locator("#youtube-inline #youtube-player-view iframe")).to_be_visible()
                expect(view.locator("#btn-youtube-watch-stop")).to_be_visible()
                return view.frame_locator("#youtube-player-view iframe").locator("html")

            # A channel host and viewer each load their own player. Only the
            # provider is mocked, so a paused seek must reach the other daemon.
            room = local_api(peer_url, "spaces", {"name": "Watch room"})["space"]
            space = "spaces/" + quote(room["space_id"], safe="")
            channel = local_api(peer_url, space + "/channels", {"name": "movies", "kind": "text"})["channel"]
            review = local_api(peer_url, space + "/invite-review", {"contact_id": viewer_id})
            invitation = local_api(peer_url, space + "/invite-reviewed", {
                "contact_id": viewer_id, "review": review["review"],
            })
            page.locator("#btn-open-space-modal").click()
            page.locator("#join-space-code").fill(invitation["space_invite_code"])
            page.locator("#join-space-preview").click()
            page.locator("#join-space-agree").check()
            page.locator("#join-space-accept").click()
            expect(page.locator("#conv-title")).to_have_text("movies")
            channel_path = "channels/" + quote(channel["channel_id"], safe="")
            local_api(peer_url, channel_path + "/send", {"body": video_url})
            sender = browser.new_page()
            sender.set_default_timeout(8000)
            mock_youtube(sender)
            sender.route("**/api/v1/status", desktop_status)
            sender.goto(peer_url, wait_until="domcontentloaded")
            sender.get_by_label("Browser access code").fill(issue_browser_code("peer"))
            sender.get_by_role("button", name="Connect browser").click()
            sender.get_by_title("Watch room (Epoch #1)").click()
            host_player = watch_together(sender)
            host_player.evaluate("() => window.fixtureLocalPlay()")
            host_player.evaluate("() => window.fixtureLocalPause(12)")
            with page.expect_response(lambda response: response.url.endswith(channel_path + "/watch-sync")
                                      and response.request.post_data_json["signal"]["action"] == "request") as joined:
                follower = watch_together(page)
            self.assertEqual(joined.value.status, 200)
            expect(page.locator("#youtube-watch-status")).to_contain_text("Press Play in YouTube")
            self.assertEqual(follower.evaluate("() => window.fixtureCalls"), [])
            follower.evaluate("() => window.fixtureLocalPlay()")
            expect(follower).to_have_attribute("data-fixture-position-ms", "12000")
            host_player.evaluate("() => window.fixtureLocalSeek(15)")
            expect(follower).to_have_attribute("data-fixture-position-ms", "15000")

            # The host saves the fetched clip. A viewer with a local copy can
            # follow the same channel post without another provider request.
            before = len(provider_requests)
            for view in (sender, page):
                view.locator("#btn-stop-youtube").click()
            expect(page.locator("#btn-load-video")).to_be_hidden()
            self.assertEqual(copy_requests, [])
            sender.locator("#btn-load-video").click()
            host_video = sender.locator("#youtube-player-view video")
            expect(host_video).to_have_js_property("duration", 6)
            save = sender.locator("#btn-save-video")
            expect(save).to_have_attribute("href", re.compile("^blob:"))
            attach = sender.locator("#btn-attach-video")
            expect(attach).to_be_hidden()  # A channel is not a DM destination.
            with sender.expect_download() as download:
                save.click()
            local_copy = self.temp_dir / "video.webm"
            download.value.save_as(local_copy)
            self.assertEqual(local_copy.read_bytes(), clip)
            video = page.locator("#youtube-player-view video")
            choose = page.locator("#youtube-local-file")
            expect(page.locator("#btn-choose-video")).to_be_visible()
            choose.set_input_files(local_copy)
            expect(video).to_have_js_property("duration", 6)
            await_play = "async video => { await video.play(); video.pause(); }"
            video.evaluate(await_play)
            host_video.evaluate("video => video.play()")
            expect(video).to_have_js_property("paused", False)
            host_video.evaluate("video => video.pause()")
            expect(video).to_have_js_property("paused", True)
            host_video.evaluate("video => { video.currentTime = 3; }")
            expect(video).to_have_js_property("currentTime", 3)
            first_url = video.evaluate("video => video.src")
            page.locator("#btn-stop-youtube").click()
            expect(video).to_have_count(0)
            self.assertTrue(page.evaluate("url => window.fixtureRevokedUrls.has(url)", first_url))
            choose.set_input_files(local_copy)
            expect(video).to_have_js_property("duration", 6)
            self.assertEqual(copy_requests, [("POST", {"video_id": video_id, "user_consented": True})])
            self.assertEqual(len(provider_requests), before)
            page.locator("#rail-dm-home").click()
            expect(player).to_have_count(0)
            expect(video).to_have_count(0)
            page.locator("#contacts-list").get_by_text("watch-host", exact=True).click()
            # The media store is on an approved router. Peering the two
            # desktop daemons alone only exercises the message channel.
            relay = self.temp_dir / "media-relay"
            relay.mkdir()
            cli = locate_wbg_binary("wbg")
            self._spawn([str(locate_wbg_binary("wbgd")), "--data-dir", str(relay),
                         "--relay", "--listen-addr", "127.0.0.1:0"])
            self._wait_relay_listen_addr(cli, relay)
            spec = json.loads(subprocess.check_output(
                [str(cli), "--data-dir", str(relay), "status"], text=True, timeout=10,
            ))["relay_peer_spec"]
            for base in (url, peer_url):
                local_api(base, "peers/add-relay", {"peer_spec": spec})
            message = local_api(peer_url, peer_dm + "/send", {"body": f"Watch together {video_url}"})["message"]
            sender.locator("#rail-dm-home").click()
            sender.locator("#contacts-list").get_by_text("viewer", exact=True).click()
            draft = sender.locator("#compose-input")
            draft.fill("Keep this draft")
            sender.locator("#message-timeline .youtube-play-here").click()
            play_dm = sender.locator("#btn-play-dm-copy")
            expect(play_dm).to_be_hidden()
            sender.locator("#btn-load-video").click()
            expect(attach).to_be_visible()
            fetched = len(copy_requests)
            sends = []
            sender.on("request", lambda req: sends.append(req.url)
                      if req.url.endswith(("/send", "/send-once")) else None)
            with sender.expect_request(lambda req: req.url.endswith("/media/upload")) as upload:
                attach.click()
            payload = upload.value.post_data_json
            self.assertEqual(payload["contact_id"], viewer_id)
            self.assertEqual(base64.b64decode(payload["data_b64"]), clip)
            expect(sender.locator("#compose-attachments-list")).to_contain_text(f"video-{video_id}.webm")
            expect(draft).to_have_value("Keep this draft")
            expect(attach).to_be_hidden()
            self.assertEqual(sends, [])
            self.assertEqual(len(copy_requests), fetched)
            self.assertEqual(len(provider_requests), before)
            # Only after an explicit send can the link use the encrypted DM copy.
            sender.get_by_role("button", name="Close YouTube video").click()
            sender.locator("#btn-send-message").click()
            expect(sender.locator("#message-timeline")).to_contain_text("Keep this draft")
            sender.locator("#message-timeline .youtube-watch-together").click()
            play_dm.click()
            expect(host_video).to_have_js_property("duration", 6)
            expect(host_video).to_have_attribute("src", re.compile("^/media/video/"))
            expect(sender.locator("#btn-youtube-watch-stop")).to_be_visible()
            expect(page.locator("#message-timeline")).to_contain_text("Keep this draft")
            page.locator("#message-timeline .youtube-watch-together").click()
            page.locator("#btn-play-dm-copy").click()
            expect(video).to_have_js_property("duration", 6)
            host_video.evaluate("video => { video.currentTime = 2; }")
            expect(video).to_have_js_property("currentTime", 2)
            page.get_by_role("button", name="Close YouTube video").click()
            self.assertEqual(len(copy_requests), fetched)
            self.assertEqual(len(provider_requests), before)

            # Fetch once with consent. Reusing the sent GIF uses its encrypted
            # reference, without an external request or a second upload.
            sender.get_by_role("button", name="Close YouTube video").click()
            gif_url = "https://media.tenor.com/Example_123/coffee.gif"
            gif = (Path(__file__).parent / "ui" / "gif-coffee.gif").read_bytes()
            gif_requests, uploads = [], []

            def copy_gif(route):
                gif_requests.append(route.request.post_data_json)
                route.fulfill(content_type="image/gif", body=gif)

            sender.route("**/api/v1/desktop/gif", copy_gif)
            sender.on("request", lambda req: uploads.append(req.url) if req.url.endswith("/media/upload") else None)
            action = sender.locator("#btn-consent-compose-unfurl")
            sent_count = len(sends)
            draft.fill(gif_url)
            expect(action).to_have_text("Fetch GIF for draft")
            self.assertEqual(gif_requests, [])
            with sender.expect_request(lambda req: req.url.endswith("/media/upload")) as upload:
                action.click()
            payload = upload.value.post_data_json
            self.assertEqual(payload["contact_id"], viewer_id)
            self.assertEqual(base64.b64decode(payload["data_b64"]), gif)
            staged = sender.locator("#compose-attachments-list")
            expect(staged).to_contain_text("tenor-Example_123.gif")
            expect(draft).to_have_value(gif_url)
            expect(action).to_be_hidden()
            self.assertEqual(len(sends), sent_count)
            sender.locator("#btn-send-message").click()
            expect(draft).to_have_value("")
            draft.fill(gif_url)
            expect(action).to_have_text("Reuse GIF from this DM")
            action.click()
            expect(staged).to_contain_text("tenor-Example_123.gif")
            sender.get_by_role("button", name="Remove tenor-Example_123.gif from draft").click()
            expect(action).to_have_text("Reuse GIF from this DM")
            expect(action).to_be_visible()
            expect(sender.locator("#btn-find-saved-gif")).to_be_hidden()

            # A different DM may find a local file by name. Only an explicit
            # confirmation creates a new encrypted copy for that contact.
            third = self._spawn([
                desktop, "--data-dir", str(self.temp_dir / "third"),
                "--ui-port", "0", "--offline", "--headless",
            ])
            third_url = third.wait_for_regex(
                r"Wobbegong E2EE ready at (http://127\.0\.0\.1:\d+/)"
            ).group(1)
            pairing = page.request.post(
                third_url + "pair", headers={"Origin": third_url.rstrip("/")},
                form={"code": issue_browser_code("third")}, max_redirects=0,
            )
            origin_proof[third_url] = re.search(
                r'name="wbg-origin-proof" content="([a-f0-9]{64})"', pairing.text()
            )[1]
            local_api(third_url, "account/create", {
                "alias": "other-viewer", "passphrase": "other-viewer-test-passphrase",
            })
            other = local_api(third_url, "status")
            local_api(third_url, "peers/connect", {"addr": host["listen_addr"], "relay": False})
            local_api(peer_url, "peers/connect", {"addr": other["listen_addr"], "relay": False})
            invite = local_api(third_url, "invites/create", {})["invite_code"]
            local_api(peer_url, "invites/accept", {"invite_code": invite, "alias": "other-viewer"})
            sender.locator("#contacts-list").get_by_text("other-viewer", exact=True).click()
            draft.fill(video_url)
            sender.get_by_role("button", name="YouTube options").click()
            sender.locator("#btn-find-saved-video").click()
            expect(sender.locator("#gif-offline-only")).to_be_checked()
            expect(sender.locator("#gif-query")).to_have_value(f"video-{video_id}.")
            expect(sender.locator("#gif-results")).to_contain_text(f"video-{video_id}.webm")
            sender.get_by_role("button", name="Close media picker").click()
            expect(draft).to_have_value(video_url)
            draft.fill(gif_url)
            sender.locator("#btn-find-saved-gif").click()
            expect(sender.locator("#gif-offline-only")).to_be_checked()
            expect(sender.locator("#commons-gif-search")).to_be_hidden()
            expect(sender.locator("#saved-copy-hint")).to_be_visible()
            sender.get_by_role("button", name=re.compile(r"^Add saved tenor-Example_123\.gif from")).click()
            expect(staged).to_be_hidden()
            with sender.expect_response(lambda res: res.url.endswith("/stage-saved-gif")) as copied:
                sender.get_by_role("button", name="I have permission. Add copy").click()
            self.assertEqual(copied.value.status, 200)
            expect(staged).to_contain_text("tenor-Example_123.gif")
            expect(draft).to_have_value(gif_url)
            self.assertEqual(len(copy_requests), fetched)
            self.assertEqual(len(provider_requests), before)
            self.assertEqual(gif_requests, [{"url": gif_url, "user_consented": True}])
            self.assertEqual(len(uploads), 1)
            self.assertEqual(len(sends), sent_count + 1)
            sender.close()

            solo = page.locator("#message-timeline .youtube-play-here")
            together = page.locator("#message-timeline .youtube-watch-together")
            contacts_before_review = len(provider_requests)
            solo.click()
            expect(load).to_be_visible()
            disable = page.get_by_role("checkbox", name="Disable YouTube integration on this device")
            disable.check()
            expect(load).to_be_hidden()
            expect(solo).to_be_hidden()
            expect(together).to_be_hidden()
            expect(page.locator("#btn-open-youtube")).to_have_text("Open in browser")
            expect(page.locator("#btn-open-youtube")).to_be_visible()
            disable.uncheck()
            expect(solo).to_be_visible()
            expect(together).to_be_visible()
            page.get_by_role("button", name="Close YouTube video").click()
            self.assertEqual(len(provider_requests), contacts_before_review)
            renderer = watch_together(page)
            watch_status = page.locator("#youtube-watch-status")
            expect(watch_status).to_contain_text("Waiting for your contact")

            def host_signal(position, playing):
                local_api(peer_url, peer_dm + "/watch-sync", {
                    "message_id": message["message_id"],
                    "youtube_video_id": video_id,
                    "signal": {"action": "playback", "position_ms": position, "playing": playing},
                })

            host_signal(8000, False)
            expect(watch_status).to_contain_text("Press Play in YouTube")
            self.assertEqual(renderer.evaluate("() => window.fixtureCalls"), [])
            renderer.evaluate("() => window.fixtureLocalPlay()")
            expect(watch_status).to_have_text("Following your contact’s playback.")
            self.assertEqual(renderer.evaluate("() => window.fixtureCalls"), ["pause", "seek"])
            host_signal(8250, False)
            expect(renderer).to_have_attribute("data-fixture-position-ms", "8250")
            self.assertEqual(renderer.evaluate("() => window.fixtureCalls"), ["pause", "seek", "seek"])
            host_signal(11000, True)
            expect(renderer).to_have_attribute("data-fixture-state", "playing")
            contacts_before_drop = len(provider_requests)
            page.evaluate("() => window.fixtureDisconnectEvents()")
            expect(watch_status).to_contain_text("Connection lost")
            expect(renderer).to_have_attribute("data-fixture-state", "paused")
            with page.expect_request(lambda req: req.method == "POST" and req.url.endswith("/watch-sync")
                                     and req.post_data_json["signal"]["action"] == "request") as resync:
                page.evaluate("() => window.fixtureReconnectEvents()")
            self.assertEqual(resync.value.post_data_json["message_id"], message["message_id"])
            self.assertEqual(resync.value.post_data_json["youtube_video_id"], video_id)
            expect(watch_status).to_contain_text("Waiting for your contact")
            host_signal(16000, True)
            expect(renderer).to_have_attribute("data-fixture-state", "playing")
            expect(watch_status).to_have_text("Following your contact’s playback.")
            self.assertGreaterEqual(int(renderer.get_attribute("data-fixture-position-ms")), 16000)
            self.assertEqual(len(provider_requests), contacts_before_drop)
            page.get_by_role("button", name="Stop syncing").click()
            with page.expect_request(lambda req: req.method == "POST" and req.url.endswith("/watch-sync")) as sent:
                page.get_by_role("button", name="Share my playback").click()
            self.assertEqual(sent.value.post_data_json["youtube_video_id"], video_id)
            self.assertTrue(sent.value.post_data_json["signal"]["playing"])
            provider_contacts = len(provider_requests)
            with page.expect_request(lambda req: req.method == "POST" and req.url.endswith("/watch-sync")) as refreshed:
                page.evaluate("() => window.fixtureRefreshPlayback()")
            self.assertEqual(refreshed.value.post_data_json, sent.value.post_data_json)
            self.assertEqual(len(provider_requests), provider_contacts)
            # A seek while paused can change the position without a player state event.
            # Require the normal sampler to announce it before the 8-second refresh.
            for action, milliseconds in (("fixtureLocalPause", 20000), ("fixtureLocalSeek", 20250)):
                with page.expect_request(lambda req: req.method == "POST" and req.url.endswith("/watch-sync")
                                         and req.post_data_json["signal"].get("position_ms") == milliseconds,
                                         timeout=3500) as paused:
                    renderer.evaluate("(_, [action, ms]) => window[action](ms / 1000)", [action, milliseconds])
                self.assertFalse(paused.value.post_data_json["signal"]["playing"])
            page.locator("#btn-quick-lock").evaluate("(button) => button.click()")
            expect(player).to_have_count(0)
            expect(page.locator("#vault-gate-panel")).to_be_visible()
            self.assertIsNone(page.evaluate("() => window.fixtureRefreshPlayback"))
            self.assertEqual(metadata_requests, [])
            browser.close()

    def test_discrub_channel_pages(self) -> None:
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError as exc:
            self.skipTest(f"Python playwright package is unavailable: {exc}")

        passphrase = "discrub-test-vault-passphrase"
        launcher = self._spawn([
            sys.executable, str(SECURE_CLIENT_DIR / "launch.py"),
            "--data-dir", str(self.temp_dir / "vault"),
            "--daemon-bin", str(locate_wbg_binary("wbgd")),
            "--ui-port", "0", "--listen-addr", "127.0.0.1:0", "--no-browser",
        ])
        url = launcher.wait_for_regex(
            r"Wobbegong Secure UI listening on (http://127\.0\.0\.1:\d+/)"
        ).group(1)
        channel_id = "18446744073709551614"
        stamp = "2026-11-28T09:00:00Z"

        def upload(name, value):
            return {"name": name, "mimeType": "application/json", "buffer": json.dumps(value).encode()}

        channel = upload("reef.json", {
            "guild": {"id": "100", "name": "Fixture Discord"},
            "channel": {"id": channel_id, "type": "GuildTextChat", "name": "reef"},
            "messages": [{"id": "101", "timestamp": stamp, "content": "Reference channel message"}],
        })
        message = {
            "id": "102", "channel_id": channel_id, "timestamp": stamp,
            "author": {"username": "reef-author"}, "member": {"nick": "Map keeper"},
            "content": "Discrub chart <b>note</b>",
            "attachments": [{"filename": "chart.png", "url": "https://cdn.discordapp.com/attachments/100/chart.png"}],
            "message_reference": {"message_id": "101", "channel_id": channel_id},
            "unrelated_field": "Omit this field",
        }
        first_page = upload("reef_1.json", [message])
        next_message = {**message, "id": "103", "content": "Second Discrub page"}
        second_page = upload("reef_2.json", [next_message])
        another_channel = upload("private_1.json", [{**message, "channel_id": "500", "content": "Private message"}])
        discrub_zip = self.temp_dir / "discrub.zip"
        with zipfile.ZipFile(discrub_zip, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("reef/reef-page-2.json", json.dumps([{**next_message, "channel_id": int(channel_id)}]))
            archive.writestr("reef/reef-page-1.json", first_page["buffer"])
            archive.writestr("elsewhere/elsewhere-page-1.json", another_channel["buffer"])
            archive.writestr("reef/../ignored-page-1.json", "Unrelated path")
            archive.writestr("reef/avatar.png", "Unselected media")
        package = self.temp_dir / "discord-package.zip"
        with patch("zipfile.ZIP64_LIMIT", 1), zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(f"package/messages/c{channel_id}/channel.json", json.dumps({
                "id": channel_id, "type": "GUILD_TEXT", "name": "reef",
                "guild": {"id": "100", "name": "Fixture Discord"},
            }))
            archive.writestr(f"package/messages/c{channel_id}/messages.json", json.dumps([{
                "ID": 101, "Timestamp": stamp, "Contents": "Reference Discord Package message",
            }]))
        channel_zip = self.temp_dir / "discord-channel-exports.zip"
        with zipfile.ZipFile(channel_zip, "w", zipfile.ZIP_DEFLATED) as archive:
            for path, channel_key, channel_type, message_key, text in (
                ("reef/part-one.json", "201", "GuildTextChat", "301", "First ZIP part"),
                ("reef/part-two.json", "201", "GuildTextChat", "302", "Second ZIP part"),
                ("other.json", "202", "GuildNews", "303", "Other ZIP channel"),
                ("private.json", "203", "DirectTextChat", "304", "Private ZIP chat"),
            ):
                archive.writestr(path, json.dumps({
                    "guild": {"id": "200", "name": "Exported server"},
                    "channel": {"id": channel_key, "name": channel_key, "type": channel_type},
                    "messages": [{"id": message_key, "timestamp": stamp, "content": text}],
                }))
            archive.writestr("reef/chart.png", "Unselected media data")

        launch_kwargs = {"headless": True}
        if chromium := locate_chromium_executable():
            launch_kwargs["executable_path"] = chromium
        with sync_playwright() as pw:
            browser = pw.chromium.launch(**launch_kwargs)
            page = browser.new_page()
            page.set_default_timeout(8000)
            posts = []
            page.on("request", lambda req: posts.append(req.post_data_json)
                    if req.method == "POST" and req.url.endswith("/api/v1/archives/discord") else None)
            page.goto(url, wait_until="domcontentloaded")
            page.locator('[data-gate-tab="create"]').click()
            page.locator("#gate-create-alias").fill("archivist")
            page.locator("#gate-create-passphrase").fill(passphrase)
            page.locator('#gate-create-form button[type="submit"]').click()
            expect(page.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")
            page.locator("#btn-open-search").click()
            page.get_by_role("button", name="Open Discord export").click()

            picker = page.locator("#discord-discrub-files")
            status = page.locator("#discord-archive-status")
            results = page.locator("#discord-archive-results")
            export = page.get_by_text("Export saved channel", exact=True)
            expect(picker).to_be_hidden()
            source_file = page.locator("#discord-archive-file")
            source_file.set_input_files(first_page)
            expect(status).to_contain_text("first open the matching server channel")
            source_file.set_input_files(channel)
            expect(picker).to_be_visible()
            picker.set_input_files([first_page, another_channel])
            expect(status).to_have_text("Every Discrub message must belong to the open server channel.")
            expect(results).to_contain_text("Reference channel message")
            expect(results).not_to_contain_text("Private message")
            self.assertEqual(posts, [])

            picker.set_input_files([first_page, second_page])
            expect(results).to_contain_text("Second Discrub page")
            self.assertEqual(posts, [])

            package_picker = page.locator("#discord-package-channel")
            source_file.set_input_files(channel_zip)
            expect(package_picker).to_be_visible()
            expect(package_picker.locator("option")).to_have_count(3)
            expect(page.locator("#discord-package-help")).to_contain_text("1 unsupported file was skipped")
            package_picker.select_option("200/201")
            expect(results).to_contain_text("First ZIP part")
            expect(results).to_contain_text("Second ZIP part")
            expect(results).not_to_contain_text("Other ZIP channel")
            expect(results).not_to_contain_text("Private ZIP chat")
            expect(page.get_by_role("button", name="Save to vault")).to_be_disabled()
            self.assertEqual(posts, [])
            page.locator("#discord-archive-consent").check()
            with page.expect_response(lambda res: res.request.method == "POST" and
                                      res.url.endswith("/api/v1/archives/discord")) as zip_save:
                page.get_by_role("button", name="Save to vault").click()
            self.assertEqual(zip_save.value.status, 200)
            self.assertEqual(len(posts), 1)
            self.assertTrue(posts[0]["authorized_to_retain"])
            zip_parts = [json.loads(part) for part in posts[0]["source_parts"]]
            self.assertEqual([part["channel"]["id"] for part in zip_parts], ["201", "201"])
            self.assertEqual([part["messages"][0]["id"] for part in zip_parts], ["301", "302"])
            page.locator("#discord-saved-channel").select_option("200/201")
            page.get_by_role("button", name="Open saved", exact=True).click()
            expect(results).to_contain_text("First ZIP part")
            expect(results).to_contain_text("Second ZIP part")
            posts.clear()

            source_file.set_input_files(package)
            expect(package_picker).to_be_visible()
            package_picker.select_option(channel_id)
            expect(results).to_contain_text("Reference Discord Package message")

            picker.set_input_files(discrub_zip)
            groups = page.locator("#discord-discrub-zip-group")
            expect(groups).to_be_visible()
            expect(groups.locator("option")).to_have_count(3)
            expect(results).to_contain_text("Reference Discord Package message")
            expect(results).not_to_contain_text("Second Discrub page")
            groups.select_option("elsewhere/elsewhere")
            expect(status).to_have_text("Every Discrub message must belong to the open server channel.")
            expect(results).not_to_contain_text("Private message")
            groups.select_option("reef/reef")
            expect(results).to_contain_text("Second Discrub page")
            expect(results).to_contain_text("Discrub chart <b>note</b>")
            expect(results).to_contain_text("References message 101")
            expect(status).to_contain_text("1 reply target missing here")
            expect(results.get_by_text("Reply in Discord", exact=True)).to_have_count(0)
            expect(export).to_be_hidden()
            expect(page.get_by_role("button", name="Save to vault")).to_be_disabled()
            self.assertEqual(posts, [])
            page.locator("#discord-archive-consent").check()
            with page.expect_response(lambda res: res.request.method == "POST" and
                                      res.url.endswith("/api/v1/archives/discord")) as pending:
                page.get_by_role("button", name="Save to vault").click()
            self.assertEqual(pending.value.status, 200)
            self.assertEqual(len(posts), 1)
            saved = json.loads(posts[0]["source_json"])
            self.assertEqual(saved["channel"]["id"], channel_id)
            self.assertEqual(saved["wobbegong_source"], "discrub_json")
            self.assertEqual([item["id"] for item in saved["messages"]], ["102", "103"])
            self.assertNotIn("unrelated_field", posts[0]["source_json"])
            self.assertNotIn("Private message", posts[0]["source_json"])
            expect(groups).to_be_hidden()

            page.get_by_role("button", name="Clear view").click()
            page.get_by_role("searchbox", name="Search Discord archives").fill("map keeper chart")
            page.get_by_role("button", name="Search saved channels").click()
            page.get_by_role("button", name="Open message").click()
            expect(results).to_contain_text("Discrub JSON")
            expect(status).to_contain_text("Partial view")
            expect(status).not_to_contain_text("missing here")
            page.evaluate("() => { window.open = (...args) => { window.chosenLink = args } }")
            results.get_by_text("Reply in Discord", exact=True).click()
            self.assertIsNone(page.evaluate("window.chosenLink"))
            results.get_by_role("button", name="Open in Discord to reply").click()
            self.assertEqual(page.evaluate("window.chosenLink"), [
                f"https://discord.com/channels/100/{channel_id}/102", "_blank", "noopener,noreferrer"])
            expect(results).to_contain_text("Discrub chart <b>note</b>")
            results.get_by_text("Attachment references", exact=True).press("Enter")
            expect(results).to_contain_text("chart.png")
            expect(picker).to_be_visible()

            edited = {**message, "content": "Updated reef chart"}
            picker.set_input_files(upload("reef_3.json", [edited]))
            expect(results).to_contain_text("Updated reef chart")
            page.locator("#discord-archive-consent").check()
            page.get_by_role("button", name="Save to vault").click()
            expect(export).to_be_visible()
            search = page.get_by_role("searchbox", name="Search Discord archives")
            search.fill("Updated reef chart")
            expect(status).to_contain_text("1 with conflicting text")
            expect(results).to_contain_text("Conflicting text")
            expect(results).not_to_contain_text("Second Discrub page")
            export.press("Enter")

            archive_url = f"{url}api/v1/archives/discord/100/{channel_id}"
            download_button = page.get_by_role("button", name="Download channel JSON")
            downloads = []
            outbound = []
            page.on("download", lambda event: downloads.append(event))
            page.on("request", lambda req: outbound.append(req.url)
                    if req.url.startswith(("http://", "https://")) and not req.url.startswith(url) else None)
            with page.expect_download() as download, page.expect_response(archive_url) as archive_response:
                download_button.press("Enter")
            self.assertEqual(download.value.suggested_filename, f"wobbegong-discord-100-{channel_id}.json")
            export_json = json.loads(download.value.path().read_bytes())
            self.assertEqual(export_json["format"], "wobbegong.discord-channel")
            self.assertEqual(export_json["version"], 1)
            saved_channel = export_json["archive"]
            self.assertEqual(saved_channel["channel_id"], channel_id)
            self.assertEqual([entry["id"] for entry in saved_channel["entries"]], ["102", "103"])
            entry = saved_channel["entries"][0]
            self.assertEqual(entry["text"], "Updated reef chart")
            self.assertEqual(entry["previous_versions"][0]["text"], "Discrub chart <b>note</b>")
            self.assertEqual(entry["attachments"][0]["fileName"], "chart.png")
            self.assertNotIn("unrelated_field", json.dumps(export_json))

            # Hold an authorized response in flight until the vault has locked.
            saved_response = archive_response.value.body()
            held = []
            page.route(archive_url, lambda route: held.append(route))
            with page.expect_request(archive_url):
                download_button.press("Enter")
            expect(download_button).to_be_disabled()
            page.locator("#btn-quick-lock").evaluate("(button) => button.click()")
            expect(page.locator("#vault-gate-panel")).to_be_visible()
            self.assertEqual(len(held), 1)
            held[0].fulfill(status=200, content_type="application/json", body=saved_response)
            expect(page.locator("#btn-export-discord-archive")).to_be_enabled()
            expect(export).to_be_hidden()
            self.assertEqual(len(downloads), 1)
            self.assertEqual(outbound, [])

            page.unroute(archive_url)
            page.locator("#gate-unlock-passphrase").fill(passphrase)
            with page.expect_response(lambda res: res.url.endswith("/api/v1/events")):
                page.get_by_role("button", name="Unlock vault", exact=True).click()
            observer = browser.new_page()
            observer.set_default_timeout(8000)
            with observer.expect_response(lambda res: res.url.endswith("/api/v1/events")):
                observer.goto(url, wait_until="domcontentloaded")

            def open_saved(view):
                view.locator("#btn-open-search").click()
                view.get_by_role("button", name="Open Discord export").click()
                view.locator("#discord-saved-channel").select_option(f"100/{channel_id}")
                view.get_by_role("button", name="Open saved", exact=True).click()
                expect(view.locator("#discord-archive-results")).to_contain_text("Updated reef chart")

            open_saved(page)
            open_saved(observer)

            # Hold another read in the observing browser until the archive is removed.
            held_reads = []
            observer.route(archive_url, lambda route: held_reads.append(route))
            observer.locator("#discord-saved-channel").select_option(f"100/{channel_id}")
            with observer.expect_request(archive_url):
                observer.get_by_role("button", name="Open saved", exact=True).click()
            page.get_by_text("Remove saved channel", exact=True).press("Enter")
            with page.expect_response(archive_url + "/delete") as removal:
                page.get_by_role("button", name="Remove from vault").press("Enter")
            self.assertTrue(removal.value.json()["deleted"])
            observer_status = observer.locator("#discord-archive-status")
            observer_results = observer.locator("#discord-archive-results")
            expect(observer_status).to_contain_text("removed from this vault")
            expect(observer_results).to_be_empty()
            expect(results).to_be_empty()
            expect(observer.locator('#discord-saved-channel option[value^="100/"]')).to_have_count(0)
            self.assertEqual(len(held_reads), 1)
            with observer.expect_response(archive_url) as late_response:
                held_reads[0].fulfill(status=200, content_type="application/json", body=saved_response)
            self.assertEqual(late_response.value.body(), saved_response)
            observer.bring_to_front()
            observer.evaluate(
                "() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))"
            )
            expect(observer_status).to_contain_text("removed from this vault")
            expect(observer_results).to_be_empty()
            expect(observer.get_by_text("Export saved channel", exact=True)).to_be_hidden()
            observer.get_by_role("searchbox", name="Search Discord archives").fill("Updated reef chart")
            observer.get_by_role("button", name="Search saved channels").click()
            expect(observer_status).to_contain_text("0 matches")
            browser.close()

    def test_live_three_node_chromium_gui_and_local_prototype(self) -> None:
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError as exc:
            self.skipTest(f"Python playwright package is unavailable: {exc}")

        wbgd_bin = locate_wbg_binary("wbgd")
        wbg_bin = locate_wbg_binary("wbg")
        chromium_bin = locate_chromium_executable()

        relay_dir = self.temp_dir / "relay"
        alice_dir = self.temp_dir / "alice"
        bob_dir = self.temp_dir / "bob"
        for d in (relay_dir, alice_dir, bob_dir):
            d.mkdir(parents=True, exist_ok=True)

        # 1. Spawn BlindRelay + Alice launch.py + Bob launch.py on ephemeral 127.0.0.1 ports
        self._spawn(
            [
                str(wbgd_bin),
                "--data-dir",
                str(relay_dir),
                "--listen-addr",
                "127.0.0.1:0",
                "--relay",
            ]
        )
        relay_addr = self._wait_relay_listen_addr(wbg_bin, relay_dir)
        self.assertTrue(relay_addr.startswith("127.0.0.1:"))

        alice_launcher = self._spawn(
            [
                sys.executable,
                str(SECURE_CLIENT_DIR / "launch.py"),
                "--data-dir",
                str(alice_dir),
                "--daemon-bin",
                str(wbgd_bin),
                "--ui-port",
                "0",
                "--listen-addr",
                "127.0.0.1:0",
                "--no-browser",
                "--publish-public-handles",
            ]
        )
        alice_url = alice_launcher.wait_for_regex(
            r"Wobbegong Secure UI listening on (http://127\.0\.0\.1:\d+/)"
        ).group(1)

        bob_launcher = self._spawn(
            [
                sys.executable,
                str(SECURE_CLIENT_DIR / "launch.py"),
                "--data-dir",
                str(bob_dir),
                "--daemon-bin",
                str(wbgd_bin),
                "--ui-port",
                "0",
                "--listen-addr",
                "127.0.0.1:0",
                "--no-browser",
                "--publish-public-handles",
            ]
        )
        bob_url = bob_launcher.wait_for_regex(
            r"Wobbegong Secure UI listening on (http://127\.0\.0\.1:\d+/)"
        ).group(1)

        png_upload_path = self.temp_dir / "wbg0-reef-telemetry.png"
        png_bytes = generate_multi_chunk_banner_png(png_upload_path, width=420, height=180)
        self.assertGreater(len(png_bytes), 65536, "Generated PNG must span multiple 64 KiB chunks")

        dm_shot_path = self.screenshot_dir / "gui_live_dm_verified.png"
        space_shot_path = self.screenshot_dir / "gui_live_space_threads.png"

        launch_kwargs: dict[str, object] = {
            "headless": True,
            "args": ["--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream"],
        }
        if chromium_bin:
            launch_kwargs["executable_path"] = chromium_bin

        with sync_playwright() as pw:
            browser = pw.chromium.launch(**launch_kwargs)
            try:
                ctx_alice = browser.new_context(viewport=VIEWPORT)
                ctx_bob = browser.new_context(viewport=VIEWPORT)
                page_alice = ctx_alice.new_page()
                page_bob = ctx_bob.new_page()
                page_alice.add_init_script("""
                    const getUserMedia = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
                    navigator.mediaDevices.getUserMedia = async (constraints) => {
                        const stream = await getUserMedia(constraints);
                        window.testMicTrack = stream.getAudioTracks()[0];
                        return stream;
                    };
                    const revokeObjectURL = URL.revokeObjectURL.bind(URL);
                    window.testRevokedUrls = new Set();
                    URL.revokeObjectURL = (url) => {
                        window.testRevokedUrls.add(url);
                        revokeObjectURL(url);
                    };
                    navigator.mediaDevices.getDisplayMedia = async () => {
                        const canvas = document.createElement("canvas");
                        canvas.width = 160;
                        canvas.height = 90;
                        const ctx = canvas.getContext("2d");
                        const stream = canvas.captureStream(10);
                        const track = stream.getVideoTracks()[0];
                        window.testScreenTrack = track;
                        function draw() {
                            if (track.readyState === "live") {
                                ctx.fillStyle = window.testScreenColor || "#fe3450";
                                ctx.fillRect(0, 0, canvas.width, canvas.height);
                                requestAnimationFrame(draw);
                            }
                        }
                        draw();
                        return stream;
                    };
                """)

                tel_alice = PageTelemetry("alice", page_alice)
                tel_bob = PageTelemetry("bob", page_bob)

                page_alice.goto(alice_url, wait_until="domcontentloaded")
                page_bob.goto(bob_url, wait_until="domcontentloaded")

                expect(page_alice.locator("#vault-gate-panel")).to_be_visible()
                expect(page_bob.locator("#vault-gate-panel")).to_be_visible()

                # 2. Kestrel & Marlin GUI Onboarding with Home Server Domain (`user@domain`)
                kestrel_handle = f"kestrel@{relay_addr}"
                marlin_handle = f"marlin@{relay_addr}"

                for page, alias, expected_handle, passphrase in (
                    (page_alice, "kestrel", kestrel_handle, "kestrel-wbg0-vault-passphrase"),
                    (page_bob, "marlin", marlin_handle, "marlin-wbg0-vault-passphrase"),
                ):
                    page.locator('[data-gate-tab="create"]').click()
                    expect(page.locator("#gate-create-form")).to_be_visible()
                    page.locator("#gate-create-alias").fill(alias)
                    if page is page_alice:
                        expect(page.locator("#gate-create-domain")).to_have_value("")
                        expect(page.locator("#gate-handle-preview")).to_have_text(
                            "Create a local account without a relay"
                        )
                    else:
                        page.locator("#gate-create-domain").fill(relay_addr)
                        expect(page.locator("#gate-handle-preview")).to_have_text(
                            f"Handle address: {expected_handle}"
                        )
                    page.locator("#gate-create-passphrase").fill(passphrase)
                    page.locator('#gate-create-form button[type="submit"]').click()

                    expect(page.locator("#vault-status-label")).to_have_text(
                        "SQLCipher Unlocked", timeout=15000
                    )
                    expect(page.locator("#stream-status-label")).to_have_text(
                        "NDJSON Live", timeout=15000
                    )
                    expect(page.locator("#conversation-panel")).to_be_visible()
                    if page is page_alice:
                        expect(page.locator("#local-account-address")).to_be_hidden()
                        open_settings(page, "network")
                        page.locator("#server-domain-input").fill(relay_addr)
                        page.locator('#server-domain-form button[type="submit"]').click()
                        expect(page.locator("#local-account-address")).to_have_text(
                            expected_handle, timeout=10000
                        )
                        page.locator("#modal-mesh [data-close-modal]").click()
                    expect(page.locator("#local-account-address")).to_have_text(
                        expected_handle, timeout=15000
                    )
                    expect(page.locator("#mesh-status-label")).to_contain_text(
                        "Blind Relay", timeout=15000
                    )

                # 3. Connect by `handle@domain` WITHOUT copying any `WBG0:` invite blob + Verify 60-Digit Code
                page_bob.locator("#btn-rail-invites").click()
                page_bob.locator("#btn-add-handle-open").click()
                expect(page_bob.locator("#modal-invites")).to_be_visible()
                page_bob.locator("#resolve-handle-input").fill(kestrel_handle)
                page_bob.locator('#resolve-handle-form button[type="submit"]').click()
                expect(page_bob.locator("#modal-invites")).to_be_hidden(timeout=15000)
                expect(page_bob.locator("#conv-title")).to_have_text("kestrel", timeout=15000)

                # Send initial Markdown + fenced Rust code block DM from Marlin -> Kestrel (Direct X3DH)
                md_initial = (
                    "Establishing **Direct X3DH** over `user@domain` handle directory:\n"
                    "```rust\n"
                    "fn seal_envelope(bucket: usize) -> bool {\n"
                    "    bucket >= 1024\n"
                    "}\n"
                    "```"
                )
                page_bob.locator("#compose-input").fill(md_initial)
                page_bob.locator("#compose-form").get_by_role("button", name="Send", exact=True).click()

                # Verify Kestrel's contact list auto-populates via NDJSON and renders Markdown + code block
                alice_bob_contact = page_alice.locator("#contacts-list .nav-item").first
                expect(alice_bob_contact).to_contain_text("marlin", timeout=15000)
                alice_bob_contact.click()
                expect(page_alice.locator("#conv-title")).to_have_text("marlin", timeout=10000)
                expect(
                    page_alice.locator("#message-timeline .md-code-block .md-code-lang").first
                ).to_have_text("rust", timeout=15000)
                expect(
                    page_alice.locator("#message-timeline .md-code-pre code").first
                ).to_contain_text("fn seal_envelope(bucket: usize) -> bool")
                expect(
                    page_alice.locator("#message-timeline .md-copy-code-btn").first
                ).to_be_visible()
                expect(
                    page_alice.locator("#message-timeline .msg-body strong").first
                ).to_have_text("Direct X3DH")

                # Inline author-signed message edit on Marlin -> live `(edited)` sync on Kestrel!
                message_action(page_bob, "Edit")
                expect(page_bob.locator("#message-timeline .msg-edit-textarea")).to_be_visible()
                md_edited = (
                    "Verified **Direct X3DH** + inline author-signed edit:\n"
                    "```rust\n"
                    "fn seal_envelope(bucket: usize) -> bool {\n"
                    "    bucket >= 4096\n"
                    "}\n"
                    "```"
                )
                page_bob.locator("#message-timeline .msg-edit-textarea").fill(md_edited)
                page_bob.locator(
                    "#message-timeline .msg-edit-actions button", has_text="Save"
                ).click()

                expect(
                    page_bob.locator("#message-timeline .msg-edited-badge").first
                ).to_have_text("(edited)", timeout=15000)
                expect(
                    page_alice.locator("#message-timeline .msg-edited-badge").first
                ).to_have_text("(edited)", timeout=15000)
                expect(
                    page_alice.locator("#message-timeline .md-code-pre code").first
                ).to_contain_text("bucket >= 4096", timeout=15000)

                # Keep every header action reachable as the conversation column narrows.
                for width in (1280, 412):
                    page_alice.set_viewport_size({"width": width, "height": 800})
                    if width == 1280:
                        expect(page_alice.locator("#right-inspector")).to_be_hidden()
                        open_inspector(page_alice)
                        expect(page_alice.locator("#right-inspector")).to_be_visible()
                    expect(page_alice.locator("#chat-more")).to_be_visible()
                    expect(page_alice.locator("#btn-toggle-call-deck")).to_be_visible()
                    clipped = page_alice.locator("#conv-header").evaluate("""header => {
                        const bounds = header.getBoundingClientRect();
                        return [...header.querySelectorAll(".conv-header-actions button")]
                            .filter(button => button.getClientRects().length)
                            .filter(button => {
                                const r = button.getBoundingClientRect();
                                const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
                                return r.left < bounds.left || r.right > bounds.right || !button.contains(hit);
                            }).map(button => button.id);
                    }""")
                    self.assertEqual(clipped, [], f"Clipped conversation controls at width {width}")

                # Open from the phone-size view before comparing codes.
                page_alice.locator("#chat-more").click()
                expect(page_alice.locator("#chat-tools #btn-open-search")).to_be_visible()
                expect(page_alice.locator("#chat-tools #btn-quick-lock")).to_be_visible()
                page_alice.locator("#chat-more").click()
                page_alice.get_by_role("button", name="Unverified contact. Verify 60-digit safety code").click()
                expect(page_alice.locator("#modal-verify")).to_be_visible()
                page_alice.set_viewport_size(VIEWPORT)
                page_bob.locator("#btn-verify-contact").click()
                expect(page_bob.locator("#modal-verify")).to_be_visible()

                alice_peer_code = page_alice.locator("#verify-safety-input")
                bob_peer_code = page_bob.locator("#verify-safety-input")
                expect(alice_peer_code).to_have_value("")
                expect(bob_peer_code).to_have_value("")
                alice_code = page_alice.locator("#verify-local-code").input_value()
                bob_code = page_bob.locator("#verify-local-code").input_value()
                self.assertRegex(alice_code, r"^\d{5}(?:-\d{5}){11}$")
                self.assertEqual(alice_code, bob_code)

                alice_peer_code.fill(bob_code)
                bob_peer_code.fill(alice_code)
                page_alice.locator('#verify-contact-form button[type="submit"]').click()
                page_bob.locator('#verify-contact-form button[type="submit"]').click()

                expect(page_alice.locator("#btn-verify-contact")).to_have_text(
                    "✓ Verified", timeout=10000
                )
                expect(page_bob.locator("#btn-verify-contact")).to_have_text(
                    "✓ Verified", timeout=10000
                )
                expect(page_alice.locator("#contacts-list .trust-verified")).to_contain_text(
                    "Verified"
                )
                expect(page_bob.locator("#contacts-list .trust-verified")).to_contain_text(
                    "Verified"
                )
                bob_id = page_bob.evaluate("""async () => {
                    const res = await fetch("/api/v1/status", {headers: {"X-Wbg-Ui-Request": "1"}});
                    return (await res.json()).account.account_id;
                }""")
                ctx_alice.grant_permissions(["clipboard-read", "clipboard-write"], origin=alice_url.rstrip("/"))
                copy_contact = page_alice.get_by_role("button", name="Copy contact ID")
                expect(copy_contact).to_have_text(bob_id[:13] + "…" + bob_id[-6:])
                copy_contact.click()
                self.assertEqual(page_alice.evaluate("navigator.clipboard.readText()"), bob_id)

                # Preview only the selected server transcript from a local Discord package.
                package = self.temp_dir / "discord-package.zip"
                with patch("zipfile.ZIP64_LIMIT", 1), zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr("package/messages/c101/channel.json", json.dumps({
                        "id": "101", "type": "GUILD_TEXT", "name": "reef",
                        "guild": {"id": "100", "name": "Fixture Discord"},
                    }))
                    archive.writestr("package/messages/c101/messages.json", json.dumps([{
                        "ID": 18446744073709551614, "Timestamp": "2026-11-28T09:00:00Z",
                        "Contents": "Selected server package message",
                        "Attachments": "https://cdn.discordapp.com/attachments/101/map.png",
                    }]))
                    for channel_id, kind in (("104", "GROUP_DM"), ("105", 0)):
                        archive.writestr(f"package/messages/c{channel_id}/channel.json", json.dumps({
                            "id": channel_id, "type": kind, "name": "excluded chat" if channel_id == "104" else "maps",
                            "guild": {"id": "100", "name": "Fixture Discord"},
                        }))
                        archive.writestr(f"package/messages/c{channel_id}/messages.json", "unopened transcript")
                    archive.writestr("package/account/user.json", "unrelated account data")

                standard_package = self.temp_dir / "discord-package-standard.zip"
                with zipfile.ZipFile(package) as source, zipfile.ZipFile(standard_package, "w") as target:
                    for name in source.namelist():
                        target.writestr(name, source.read(name))

                package_posts = []
                def observe_package_save(request):
                    if request.method == "POST" and request.url.endswith("/api/v1/archives/discord"):
                        package_posts.append(request.post_data_json)

                page_alice.on("request", observe_package_save)
                page_alice.locator("#btn-open-search").click()
                page_alice.get_by_role("button", name="Open Discord export").click()
                picker = page_alice.locator("#discord-package-channel")
                for candidate in (standard_package, package):
                    page_alice.locator("#discord-archive-file").set_input_files(str(candidate))
                    expect(picker.locator("option")).to_have_count(3)
                    expect(picker).not_to_contain_text("excluded chat")
                expect(page_alice.locator("#discord-archive-save")).to_be_hidden()
                picker.select_option("101")
                expect(page_alice.locator("#discord-archive-results")).to_contain_text("Selected server package message")
                self.assertEqual(package_posts, [])
                page_alice.locator("#discord-archive-consent").check()
                with page_alice.expect_response(lambda res: res.request.method == "POST" and
                                                res.url.endswith("/api/v1/archives/discord")) as pending:
                    page_alice.get_by_role("button", name="Save to vault").click()
                self.assertEqual(pending.value.status, 200)
                self.assertEqual(len(package_posts), 1)
                retained = json.loads(package_posts[0]["source_json"])
                self.assertEqual(retained["channel"]["id"], "101")
                self.assertEqual(retained["messages"][0]["id"], "18446744073709551614")
                self.assertNotIn("unopened transcript", package_posts[0]["source_json"])
                self.assertNotIn("unrelated account data", package_posts[0]["source_json"])
                page_alice.get_by_role("button", name="Clear view").click()
                page_alice.keyboard.press("Escape")

                # 4. Live 1:1 Double Ratchet DM + Multi-Chunk Encrypted PNG Upload
                with page_alice.expect_file_chooser() as fc_info:
                    page_alice.locator("#compose-add").click()
                    page_alice.locator("#btn-attach-media").click()
                fc_info.value.set_files(str(png_upload_path))
                expect(page_alice.locator("#compose-attachments-list")).to_be_visible(
                    timeout=15000
                )
                expect(page_alice.locator("#compose-attachments-list")).to_contain_text(
                    "wbg0-reef-telemetry.png"
                )

                dm_text = (
                    "Signal-grade X3DH + Double Ratchet DM with 4-chunk 64 KiB encrypted PNG "
                    "routed through the blind SealedEnvelope relay."
                )
                page_alice.locator("#compose-input").fill(dm_text)
                page_alice.locator("#btn-send-message").click()

                # Verify Bob's Chromium window shows the DM before opening the image.
                expect(page_bob.locator("#message-timeline")).to_contain_text(
                    dm_text, timeout=20000
                )
                bob_img = page_bob.locator("#message-timeline img.attachment-media-img").first
                expect(bob_img).to_have_count(0)
                page_bob.get_by_role("button", name="Open for this session", exact=True).click()
                expect(bob_img).to_be_visible(timeout=20000)
                page_bob.wait_for_function(
                    """() => {
                        const img = document.querySelector('#message-timeline img.attachment-media-img');
                        return Boolean(img && img.complete && img.naturalWidth === 420 && img.naturalHeight === 180);
                    }""",
                    timeout=20000,
                )

                # Also ensure Alice's inline <img> decrypted and her receipt advances to "4/4 Read"
                page_alice.wait_for_function(
                    """() => {
                        const img = document.querySelector('#message-timeline img.attachment-media-img');
                        return Boolean(img && img.complete && img.naturalWidth === 420 && img.naturalHeight === 180);
                    }""",
                    timeout=20000,
                )
                expect(page_alice.locator("#message-timeline .receipt-badge").first).to_have_text(
                    "4/4 Read", timeout=20000
                )

                # Send a short live confirmation reply from Bob so the 1:1 DM view shows two-way exchange
                bob_reply = "Verified 60-digit safety shield & decrypted 4-chunk PNG cleanly on Bob!"
                uploads = []
                page_bob.on(
                    "request",
                    lambda request: uploads.append(request.url)
                    if request.url.endswith("/api/v1/media/upload") else None,
                )
                page_bob.get_by_role("button", name="Reuse in this DM").first.click()
                expect(page_bob.locator("#compose-attachments-list")).to_contain_text(
                    "wbg0-reef-telemetry.png"
                )
                page_bob.locator("#compose-input").fill(bob_reply)
                page_bob.locator("#btn-send-message").click()
                expect(page_alice.locator("#message-timeline")).to_contain_text(
                    bob_reply, timeout=15000
                )
                expect(page_bob.locator("#message-timeline .receipt-badge").last).to_have_text(
                    "4/4 Read", timeout=20000
                )
                expect(page_alice.locator("#message-timeline img.attachment-media-img")).to_have_count(2)
                self.assertEqual(uploads, [], "Reusing an attachment must skip upload")

                voice_requests = []
                page_alice.on(
                    "request",
                    lambda request: voice_requests.append(request.url) if request.method == "POST"
                    and (request.url.endswith("/media/upload") or request.url.endswith("/send")) else None,
                )
                record_note = page_alice.get_by_role("button", name="Record a voice note")
                stop_note = page_alice.get_by_role("button", name="Stop recording")
                note_preview = page_alice.locator("#voice-note-preview")
                page_alice.locator("#compose-add").click()
                record_note.click()
                expect(stop_note).to_be_visible()
                self.assertEqual(page_alice.evaluate("window.testMicTrack.readyState"), "live")
                page_alice.get_by_role("button", name="Discard voice note").click()
                expect(note_preview).to_be_hidden()
                self.assertEqual(page_alice.evaluate("window.testMicTrack.readyState"), "ended")
                self.assertEqual(voice_requests, [], "Discarded audio must stay on the device")

                page_alice.locator("#compose-add").click()
                record_note.click()
                expect(stop_note).to_be_visible()
                # Let the fake microphone supply audio for the real encoder.
                page_alice.wait_for_timeout(500)
                stop_note.click()
                expect(note_preview).to_be_visible()
                self.assertEqual(page_alice.evaluate("window.testMicTrack.readyState"), "ended")
                self.assertEqual(voice_requests, [], "The preview must stay on the device")
                preview_url = note_preview.get_attribute("src")
                page_alice.get_by_role("button", name="Attach voice note").click()
                expect(page_alice.locator("#compose-attachments-list")).to_contain_text("voice-note.webm")
                expect(note_preview).not_to_have_attribute("src", re.compile(".+"))
                self.assertTrue(page_alice.evaluate(
                    "(url) => window.testRevokedUrls.has(url)", preview_url
                ))
                self.assertEqual(len(voice_requests), 1, "Attaching must stage one upload")
                self.assertTrue(voice_requests[0].endswith("/media/upload"))
                expect(page_bob.locator("#message-timeline")).not_to_contain_text("voice-note.webm")
                page_alice.locator("#btn-send-message").click()
                received_note = page_bob.locator("#message-timeline .attachment-card", has_text="voice-note.webm")
                received_note.get_by_role("button", name="Open for this session", exact=True).click()
                received_audio = page_bob.locator("#message-timeline audio")
                expect(received_audio).to_be_visible(timeout=15000)
                page_bob.wait_for_function(
                    """() => {
                        const audio = document.querySelector("#message-timeline audio");
                        return audio?.currentSrc.startsWith("blob:") && audio.readyState >= 2;
                    }""",
                    timeout=15000,
                )
                expect(page_bob.locator("#message-timeline")).to_contain_text("voice-note.webm")
                open_settings(page_alice, "storage")
                page_alice.get_by_role("button", name="Manage local copies").click()
                local_files = page_alice.locator("#local-media-inventory-results")
                expect(local_files.locator(".attachment-filename", has_text="wbg0-reef-telemetry.png")).to_have_count(1)
                voice_copy = local_files.locator(".attachment-card", has_text="voice-note.webm")
                expect(voice_copy).to_contain_text("encrypted")
                voice_copy.get_by_text("Remove local copy", exact=True).click()
                voice_copy.get_by_role("button", name="Remove from this device").click()
                expect(voice_copy).to_have_count(0)
                expect(local_files).to_contain_text("wbg0-reef-telemetry.png")
                page_alice.keyboard.press("Escape")
                expect(local_files.locator(".attachment-card")).to_have_count(0)
                page_alice.get_by_role("button", name="Reuse in this DM").first.click()

                expect(page_alice.locator("#toast-container .toast")).to_have_count(
                    0, timeout=6000
                )
                page_alice.screenshot(path=str(dm_shot_path), full_page=False)
                self.assertEqual(png_dimensions(dm_shot_path), (1440, 900))

                # 5. Serverless Space History Sync (pre-join message), Thread Drawer, Reactions,
                #    `WBGPCM1` Voice + Screen Call Frames, & `Ctrl+K` Quick Switcher
                page_alice.locator("#btn-open-space-modal").click()
                expect(page_alice.locator("#modal-spaces")).to_be_visible()
                page_alice.locator("#create-space-name").fill("Reef Research")
                page_alice.locator('#create-space-form button[type="submit"]').click()
                expect(page_alice.locator("#space-header-title")).to_have_text(
                    "Reef Research", timeout=15000
                )

                page_alice.locator("#btn-open-create-channel").click()
                expect(page_alice.locator("#modal-spaces")).to_be_visible()
                page_alice.locator("#create-channel-name").fill("general")
                page_alice.locator("#create-channel-kind").select_option("text")
                page_alice.locator('#create-channel-form button[type="submit"]').click()
                expect(page_alice.locator("#conv-title")).to_have_text("general", timeout=15000)
                expect(page_alice.locator("#compose-attachments-list")).to_be_hidden()

                # Kestrel posts a `#general` message + reaction BEFORE Marlin is invited so Marlin
                # proves encrypted `SpaceHistorySnapshot` sync upon joining!
                chan_root_text = (
                    "Pre-join Epoch #1 history snapshot in #general — synced from encrypted BlockStore."
                )
                page_alice.locator("#compose-input").fill(chan_root_text)
                page_alice.locator("#btn-send-message").click()
                expect(page_alice.locator("#message-timeline")).to_contain_text(
                    chan_root_text, timeout=15000
                )
                message_action(page_alice, "+ 🔒")
                expect(
                    page_alice.locator("#message-timeline .reaction-chip", has_text="🔒 1")
                ).to_be_visible(timeout=15000)

                # Invite Marlin to Reef Research via the Right Inspector Members pane
                page_alice.locator("#btn-open-space-invite").click()
                expect(page_alice.locator("#inspector-members-pane")).to_be_visible()
                contact_picker = page_alice.locator("#space-invite-contact-select")
                selected = contact_picker.select_option(value=bob_id)
                reef_rail = page_alice.get_by_title("Reef Research (Epoch #1)")
                # Reselecting the current Space refreshes the same pane as a background event.
                reef_rail.click()
                expect(contact_picker).to_have_value(selected[0], timeout=1000)
                page_alice.locator('#space-invite-form button[type="submit"]').click()
                expect(page_alice.locator("#space-invite-account")).to_have_text(bob_id)
                page_alice.locator("#space-invite-confirm").click()
                expect(page_alice.locator("#space-invite-output-wrap")).to_be_visible(
                    timeout=15000
                )
                page_alice.locator("#btn-copy-space-invite").click()
                space_invite_code = page_alice.evaluate("navigator.clipboard.readText()")
                self.assertTrue(space_invite_code.startswith("WBG0:"))
                expect(page_alice.locator("#space-invite-code-out")).to_have_text(
                    space_invite_code[:13] + "…" + space_invite_code[-6:]
                )
                page_alice.locator("#rail-dm-home").click()
                expect(page_alice.locator("#space-invite-code-out")).to_have_text("")
                reef_rail.click()
                expect(contact_picker).to_have_value("")

                # Join Reef Research in Marlin's GUI -> verify pre-join `#general` history & 🔒 reaction sync!
                page_bob.locator("#btn-open-space-modal").click()
                expect(page_bob.locator("#modal-spaces")).to_be_visible()
                page_bob.locator("#join-space-code").fill(space_invite_code)
                page_bob.locator('#join-space-form button[type="submit"]').click()
                expect(page_bob.locator("#join-space-review")).to_contain_text("Reef Research")
                expect(page_bob.locator("#join-space-accept")).to_be_disabled()
                page_bob.locator("#join-space-agree").check()
                page_bob.locator("#join-space-accept").click()
                expect(page_bob.locator("#space-header-title")).to_have_text(
                    "Reef Research", timeout=15000
                )
                expect(page_bob.locator("#conv-title")).to_have_text("general", timeout=15000)
                expect(page_bob.locator("#message-timeline")).to_contain_text(
                    chan_root_text, timeout=20000
                )
                expect(
                    page_bob.locator("#message-timeline .reaction-chip", has_text="🔒 1")
                ).to_be_visible(timeout=15000)

                # Marlin reacts with ⚡ -> verify live sync back to Kestrel
                message_action(page_bob, "+ ⚡")
                expect(
                    page_alice.locator("#message-timeline .reaction-chip", has_text="⚡ 1")
                ).to_be_visible(timeout=15000)

                # Open Thread drawer in Kestrel & send a thread reply -> verify live sync in Marlin
                message_action(page_alice, "Thread")
                expect(page_alice.locator("#thread-active-wrap")).to_be_visible()
                thread_reply_alice = "Focused side-thread reply encrypted under Space Epoch #1."
                page_alice.locator("#thread-compose-input").fill(thread_reply_alice)
                page_alice.locator("#btn-send-thread-reply").click()

                bob_thread_pill = page_bob.locator("#message-timeline .thread-open-pill").first
                expect(bob_thread_pill).to_contain_text("1 thread reply", timeout=20000)
                bob_thread_pill.click()
                expect(page_bob.locator("#thread-replies-list")).to_contain_text(
                    thread_reply_alice, timeout=10000
                )

                # Marlin posts a second reply inside the open Thread drawer -> live sync to Kestrel
                thread_reply_bob = "Marlin synced Space history & confirmed Ed25519 sender signature!"
                page_bob.locator("#thread-compose-input").fill(thread_reply_bob)
                page_bob.locator("#btn-send-thread-reply").click()
                expect(page_alice.locator("#thread-replies-list")).to_contain_text(
                    thread_reply_bob, timeout=20000
                )

                # Open Encrypted Voice & Screen Call Deck in both UIs, join, stream audible WBGPCM1
                # voice packets + encrypted screen frame!
                page_alice.locator("#btn-toggle-call-deck").click()
                page_bob.locator("#btn-toggle-call-deck").click()
                expect(page_alice.locator("#call-deck")).to_be_visible()
                expect(page_bob.locator("#call-deck")).to_be_visible()

                page_alice.locator("#btn-call-join").click()
                page_bob.locator("#btn-call-join").click()
                expect(page_alice.locator("#btn-call-leave")).to_be_visible(timeout=15000)
                expect(page_bob.locator("#btn-call-leave")).to_be_visible(timeout=15000)
                expect(page_alice.locator("#call-participants")).to_contain_text(
                    "marlin", timeout=15000
                )
                expect(page_bob.locator("#call-participants")).to_contain_text(
                    "kestrel", timeout=15000
                )

                # Activate audible WBGPCM1 stream on Kestrel + send encrypted screen frame -> verify RX on Marlin
                page_alice.locator("#btn-call-audio-toggle").click()
                expect(page_alice.locator("#btn-call-audio-toggle")).to_have_text("Mute microphone")
                page_alice.locator("#btn-call-screen-toggle").click()

                page_bob.wait_for_function(
                    """() => {
                        const txt = (document.getElementById('call-telemetry') || {}).textContent || '';
                        const m = txt.match(/RX\\s+(\\d+)\\s+audio\\s*\\/\\s*(\\d+)\\s+screen/);
                        return Boolean(m && Number(m[1]) >= 1 && Number(m[2]) >= 1);
                    }""",
                    timeout=20000,
                )
                expect(page_bob.locator("#screen-canvas-overlay")).to_be_hidden()
                page_bob.locator("#screen-share-canvas").click()
                expect(page_bob.locator("#modal-lightbox")).to_be_visible()
                zoom = page_bob.locator("#lightbox-screen")
                expect(zoom).to_be_visible()
                expect(page_bob.locator("#lightbox-download")).to_be_hidden()
                self.assertIsNone(page_bob.locator("#lightbox-download").get_attribute("href"))
                # A screenshot would keep the original color even as frames arrive.
                center = """channel => {
                    const canvas = document.querySelector('#lightbox-screen');
                    const pixel = canvas.getContext('2d').getImageData(
                        canvas.width >> 1, canvas.height >> 1, 1, 1).data;
                    return pixel[channel] > 180 && pixel[2 - channel] < 120;
                }"""
                page_bob.wait_for_function(center, arg=0, timeout=6000)
                page_alice.evaluate("window.testScreenColor = 'blue'")
                page_bob.wait_for_function(center, arg=2, timeout=6000)
                page_alice.locator("#btn-toggle-call-deck").click()
                expect(page_alice.locator("#call-deck")).to_be_hidden()
                stop_screen = page_alice.get_by_role("button", name="Stop screen sharing", exact=True)
                expect(stop_screen).to_be_visible()
                page_alice.locator("#btn-open-search").click()
                expect(page_alice.locator("#modal-search")).to_be_visible()
                expect(page_alice.locator("#modal-backdrop").get_by_role(
                    "button", name="Stop screen sharing", exact=True
                )).to_be_visible()
                stop_screen.click()
                expect(stop_screen).to_be_hidden()
                expect(page_alice.locator("#modal-search")).to_be_visible()
                page_alice.keyboard.press("Escape")
                page_alice.locator("#btn-toggle-call-deck").click()
                expect(page_alice.locator("#screen-share-canvas")).to_be_hidden()
                page_alice.wait_for_function('() => window.testScreenTrack.readyState === "ended"')
                expect(page_bob.locator("#screen-share-canvas")).to_be_hidden(timeout=2500)
                expect(page_bob.locator("#modal-lightbox")).to_be_hidden()
                expect(zoom).to_be_hidden()
                self.assertEqual(zoom.evaluate(
                    "z => z.getContext('2d').getImageData(z.width >> 1, z.height >> 1, 1, 1).data[3]"
                ), 0)
                expect(page_bob.locator("#lightbox-img")).not_to_have_attribute("src", re.compile(".+"))
                # Stop mic stream cleanly before taking steady screenshot
                page_alice.locator("#btn-call-audio-toggle").click()
                expect(page_alice.locator("#btn-call-audio-toggle")).to_have_text("Unmute microphone")

                # Exercise `Ctrl+K` Quick Switcher & Decrypted Timeline Search on Marlin!
                page_bob.keyboard.press("Control+k")
                expect(page_bob.locator("#modal-search")).to_be_visible()
                page_bob.locator("#search-query-input").fill("seal_envelope")
                expect(
                    page_bob.locator("#search-results-list .search-result-item").first
                ).to_contain_text("seal_envelope", timeout=10000)
                page_bob.locator("#search-query-input").fill("kestrel")
                expect(
                    page_bob.locator("#search-results-list .search-result-item").first
                ).to_contain_text("kestrel", timeout=10000)
                page_bob.locator("#modal-search [data-close-modal]").click()
                expect(page_bob.locator("#modal-search")).to_be_hidden()

                # Capture Bob's Space + Channel + Reactions + Live Thread Drawer + Live Encrypted Call Deck
                expect(page_bob.locator("#toast-container .toast")).to_have_count(
                    0, timeout=6000
                )
                page_bob.screenshot(path=str(space_shot_path), full_page=False)
                self.assertEqual(png_dimensions(space_shot_path), (1440, 900))

                # 6. Post-screenshot security & lifecycle checks in real Chromium:
                #    (a) Privacy Guard consent-gated link unfurl prompt (never auto-fetches)
                page_alice.locator("#compose-input").fill("Check https://127.0.0.1/spec")
                expect(page_alice.locator("#compose-unfurl-bar")).to_be_visible()
                expect(page_alice.locator("#compose-detected-url")).to_have_text(
                    "https://127.0.0.1/spec"
                )
                page_alice.locator("#btn-dismiss-compose-unfurl").click()
                expect(page_alice.locator("#compose-unfurl-bar")).to_be_hidden()
                page_alice.locator("#compose-input").fill("")

                #    (b) Cryptographic delete tombstone live sync across blind relay
                message_action(page_alice, "Delete")
                expect(page_alice.locator("#message-timeline")).to_contain_text(
                    "Message deleted", timeout=15000
                )
                expect(page_bob.locator("#message-timeline")).to_contain_text(
                    "Message deleted", timeout=15000
                )

                #    (c) Space Member Revocation & Epoch #1 -> Epoch #2 key rotation
                page_alice.locator("#btn-open-space-revoke").click()
                expect(page_alice.locator("#inspector-members-pane")).to_be_visible()
                page_alice.locator(
                    "#space-members-list button", has_text="Review removal"
                ).first.click()
                expect(page_alice.locator("#space-revoke-recipient")).to_contain_text("marlin")
                expect(page_alice.locator("#space-revoke-account")).to_have_text(bob_id)
                expect(page_alice.locator("#space-revoke-space")).to_contain_text("Reef Research")
                expect(page_alice.locator("#space-revoke-cancel")).to_be_focused()
                expect(page_alice.locator("#space-epoch-badge")).to_have_text("Epoch #1")
                page_alice.locator("#space-revoke-confirm").click()
                expect(page_alice.locator("#space-epoch-badge")).to_have_text(
                    "Epoch #2", timeout=15000
                )

                #    (d) Vault Lock zeroizes decrypted blob URLs in RAM & Unlock restores session
                with page_alice.expect_file_chooser() as unused_file_chooser:
                    page_alice.locator("#compose-add").click()
                    page_alice.locator("#btn-attach-media").click()
                unused_file_chooser.value.set_files({
                    "name": "unused-draft.txt",
                    "mimeType": "text/plain",
                    "buffer": b"abandoned draft",
                })
                unused_draft = page_alice.locator(".staged-attachment-pill", has_text="unused-draft.txt")
                expect(unused_draft).to_be_visible()
                unused_draft.locator("button").click()
                expect(unused_draft).to_have_count(0)
                page_alice.locator("#btn-quick-lock").click()
                expect(page_alice.locator("#vault-status-label")).to_have_text(
                    "Vault Locked", timeout=10000
                )
                expect(page_alice.locator("#sec-blob-count")).to_have_text("0")
                page_alice.locator("#gate-unlock-passphrase").fill(
                    "kestrel-wbg0-vault-passphrase"
                )
                page_alice.locator('#gate-unlock-form button[type="submit"]').click()
                expect(page_alice.locator("#vault-status-label")).to_have_text(
                    "SQLCipher Unlocked", timeout=15000
                )
                open_settings(page_alice, "storage")
                page_alice.get_by_role("button", name="Manage local copies").click()
                page_alice.get_by_role("button", name="Review unused copies").click()
                cleanup_status = page_alice.locator("#unused-media-status")
                expect(cleanup_status).to_contain_text("1 copy without a saved message uses 31 B")
                page_alice.get_by_role("button", name="Remove reviewed copies").click()
                expect(cleanup_status).to_have_text("Freed 31 B from 1 copy.")
                page_alice.keyboard.press("Escape")

                # 7. Smoke-verify untouched legacy prototype `clients/wobbegong-local` in Chromium
                local_state_file = self.temp_dir / "legacy-local-state.json"
                local_proc = self._spawn(
                    [
                        sys.executable,
                        str(LOCAL_CLIENT_BIN),
                        "--port",
                        "0",
                        "--state",
                        str(local_state_file),
                    ]
                )
                local_url = local_proc.wait_for_regex(
                    r"Wobbegong Local is ready at (http://127\.0\.0\.1:\d+/)"
                ).group(1)

                ctx_local = browser.new_context(viewport=VIEWPORT)
                page_local = ctx_local.new_page()
                tel_local = PageTelemetry("wobbegong-local", page_local)
                page_local.goto(local_url, wait_until="networkidle")
                self.assertGreater(len(page_local.locator("body").inner_text().strip()), 20)

                # Collect CSP violations & UI error toasts before closing contexts
                secure_csp = (
                    tel_alice.collect_csp_violations() + tel_bob.collect_csp_violations()
                )
                secure_error_toasts = (
                    tel_alice.collect_error_toasts() + tel_bob.collect_error_toasts()
                )
                secure_page_errors = tel_alice.page_errors + tel_bob.page_errors
                secure_console_errors = tel_alice.console_errors + tel_bob.console_errors
                secure_http_errors = tel_alice.http_errors + tel_bob.http_errors

                local_csp = tel_local.collect_csp_violations()
                local_non_favicon_http = [
                    err for err in tel_local.http_errors if not err.endswith("/favicon.ico")
                ]

                tel_alice.closing = True
                tel_bob.closing = True
                tel_local.closing = True
                ctx_local.close()
                ctx_bob.close()
                ctx_alice.close()

                # Strict zero-error assertions across both Wobbegong Secure Chromium contexts
                self.assertEqual(
                    secure_page_errors, [], f"Uncaught page errors: {secure_page_errors}"
                )
                self.assertEqual(
                    secure_console_errors,
                    [],
                    f"Console/CSP errors: {secure_console_errors}",
                )
                self.assertEqual(secure_csp, [], f"CSP violations: {secure_csp}")
                self.assertEqual(
                    secure_error_toasts, [], f"UI error toasts: {secure_error_toasts}"
                )
                self.assertEqual(
                    secure_http_errors, [], f"Failed HTTP calls: {secure_http_errors}"
                )

                # Legacy prototype assertions (untouched wobbegong-local omits /favicon.ico by design)
                self.assertEqual(
                    tel_local.page_errors,
                    [],
                    f"Legacy local page errors: {tel_local.page_errors}",
                )
                self.assertEqual(local_csp, [], f"Legacy local CSP errors: {local_csp}")
                self.assertEqual(
                    local_non_favicon_http,
                    [],
                    f"Legacy local HTTP errors: {local_non_favicon_http}",
                )
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
