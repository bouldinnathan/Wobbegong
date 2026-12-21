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
            source.locator("#vault-status-pill").click()
            source.locator("#vault-recover-access").click()
            warning.click()
            expect(source.locator("#recovery-warning-list")).to_be_hidden()
            expect(people).to_be_empty()
            source.keyboard.press("Escape")
            source.locator("#btn-verify-contact").click()
            source.locator("#verify-safety-input").fill(api(contact, "contacts")["contacts"][0]["safety_code"])
            source.locator("#verify-code-submit").click()
            expect(source.locator("#btn-verify-contact")).to_contain_text("Verified Shield")

            # A separate browser pairing shares the open vault, never the source cookie.
            observer = pair(browser, "source")
            expect(observer.locator("#vault-status-label")).to_have_text("SQLCipher Unlocked")
            observed = api(observer, "status")
            self.assertTrue(observed["browser_session_id"] != original["browser_session_id"])
            self.assertTrue(observed["account"]["account_id"] == original["account"]["account_id"])
            observer.locator("#contacts-list").get_by_text("diver", exact=True).click()
            source.locator("#vault-status-pill").click()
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
            source.locator("#vault-status-pill").click()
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
            observer.locator("#vault-status-pill").click()
            observer.locator("#vault-recover-access").click()
            observer.locator("#recovery-warning summary").click()
            expect(observer.locator("#recovery-warning-progress")).to_have_text("0 of 1 marked as warned.")
            source.keyboard.press("Escape")
            expect(people).to_be_empty()
            expect(progress).to_be_empty()
            expect(source.locator("#vault-status-pill")).to_be_focused()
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

        key_file = self.temp_dir / "fixture-key"
        key_file.touch(mode=0o600)
        key_file.write_text("fixture-key")
        desktop = str(locate_wbg_binary("wobbegong"))
        with patch.dict(os.environ, {"WBG_YOUTUBE_DATA_API_KEY_FILE": str(key_file)}):
            launcher = self._spawn([
                desktop, "--data-dir", str(self.temp_dir / "vault"),
                "--ui-port", "0", "--offline", "--headless",
            ])
        url = launcher.wait_for_regex(
            r"Wobbegong E2EE ready at (http://127\.0\.0\.1:\d+/)"
        ).group(1)
        peer = self._spawn([
            desktop, "--data-dir", str(self.temp_dir / "peer"),
            "--ui-port", "0", "--offline", "--headless",
        ])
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
            checks = []
            provider_requests = []
            eligibility = "made_for_kids"
            video_id = "M7lc1UVf-VE"
            ready_event = "options.events.onReady({target: player});"
            player_events = ready_event

            def reply_to_check(route):
                checks.append(route.request.post_data_json)
                route.fulfill(json={"eligibility": eligibility})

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

            page.route("**/api/v1/media/youtube/check", reply_to_check)
            page.route("https://www.youtube.com/iframe_api", provider_request)
            page.route("https://www.youtube-nocookie.com/embed/**", provider_request)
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
            status = page.locator("#youtube-eligibility-status")
            load = page.get_by_role("button", name="Load YouTube player")
            player = page.locator("#youtube-player-view iframe")
            expect(load).to_be_visible()
            expect(player).to_have_count(0)
            self.assertEqual(checks, [])
            self.assertEqual(provider_requests, [])

            load.click()
            expect(status).to_contain_text("Made for Kids")
            expect(player).to_have_count(0)
            self.assertEqual(provider_requests, [])
            eligibility = "eligible"
            load.click()
            expect(status).to_contain_text("YouTube player loaded")
            expect(player).to_be_visible()
            expect(page.frame_locator("#youtube-player-view iframe").locator("iframe")).to_be_visible()
            self.assertEqual(checks, [{"video_id": video_id, "user_consented": True}] * 2)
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
            disable = page.get_by_role("checkbox", name="Disable YouTube integration on this device")
            disable.check()
            expect(load).to_be_hidden()
            expect(page.get_by_role("button", name="Open on YouTube")).to_be_visible()
            disable.uncheck()
            player_events = "options.events.onError({data: 153});"
            load.click()
            expect(status).to_contain_text("did not accept this player’s referrer")
            expect(player).to_have_count(0)
            player_events = ready_event
            page.keyboard.press("Escape")
            page.locator("#compose-input").fill("")

            viewer_id = viewer["account"]["account_id"]
            peer_dm = "dms/" + quote(viewer_id, safe="")
            video_url = f"https://youtu.be/{video_id}"
            message = local_api(peer_url, peer_dm + "/send", {"body": f"Watch together {video_url}"})["message"]
            link = page.locator("#message-timeline .md-safe-link").filter(has_text=video_url)
            link.click()
            page.locator("#message-timeline .md-safe-link + .inline-row").get_by_role(
                "button", name="YouTube options"
            ).click()
            load.click()
            expect(status).to_contain_text("YouTube player loaded")
            page.get_by_role("button", name="Follow contact").click()
            watch_status = page.locator("#youtube-watch-status")
            expect(watch_status).to_contain_text("Waiting for your contact")

            def host_signal(position, playing):
                local_api(peer_url, peer_dm + "/watch-sync", {
                    "message_id": message["message_id"],
                    "youtube_video_id": video_id,
                    "signal": {"action": "playback", "position_ms": position, "playing": playing},
                })

            renderer = page.frame_locator("#youtube-player-view iframe").locator("html")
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
            contacts_before_drop = len(checks), len(provider_requests)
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
            self.assertEqual((len(checks), len(provider_requests)), contacts_before_drop)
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
                        page.locator("#mesh-status-pill").click()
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
                page_bob.locator("#btn-send-message").click()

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
                page_bob.locator(
                    "#message-timeline .msg-action-btn", has_text="Edit"
                ).first.click()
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
                        expect(page_alice.locator("#right-inspector")).to_be_visible()
                    clipped = page_alice.locator("#conv-header").evaluate("""header => {
                        const bounds = header.getBoundingClientRect();
                        return [...header.querySelectorAll(".conv-header-actions button")]
                            .filter(button => {
                                const r = button.getBoundingClientRect();
                                const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
                                return r.left < bounds.left || r.right > bounds.right || !button.contains(hit);
                            }).map(button => button.id);
                    }""")
                    self.assertEqual(clipped, [], f"Clipped conversation controls at width {width}")

                # Open from the phone-size view before comparing codes.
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

                expect(page_alice.locator("#btn-verify-contact")).to_contain_text(
                    "Verified Shield", timeout=10000
                )
                expect(page_bob.locator("#btn-verify-contact")).to_contain_text(
                    "Verified Shield", timeout=10000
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
                record_note.click()
                expect(stop_note).to_be_visible()
                self.assertEqual(page_alice.evaluate("window.testMicTrack.readyState"), "live")
                page_alice.get_by_role("button", name="Discard voice note").click()
                expect(note_preview).to_be_hidden()
                self.assertEqual(page_alice.evaluate("window.testMicTrack.readyState"), "ended")
                self.assertEqual(voice_requests, [], "Discarded audio must stay on the device")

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
                page_alice.locator("#vault-status-pill").click()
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
                page_alice.locator(
                    "#message-timeline .reaction-chip", has_text="+ 🔒"
                ).first.click()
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
                page_bob.locator(
                    "#message-timeline .reaction-chip", has_text="+ ⚡"
                ).first.click()
                expect(
                    page_alice.locator("#message-timeline .reaction-chip", has_text="⚡ 1")
                ).to_be_visible(timeout=15000)

                # Open Thread drawer in Kestrel & send a thread reply -> verify live sync in Marlin
                page_alice.locator(
                    "#message-timeline .msg-action-btn", has_text="Thread"
                ).first.click()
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
                page_alice.locator(
                    "#message-timeline .msg-action-danger", has_text="Delete"
                ).first.click()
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
                page_alice.locator("#vault-status-pill").click()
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
