"""Opt-in normal-button GTK/Qt V2 workflows over bounded owned child pipes.

Ordinary discovery opens no GUI or core host. These fixed synthetic traces do
not establish native desktop, physical input, real transfer or authorization.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time
import unittest

from testing.gui_api.capabilities import describe_backend
from testing.gui_api.protocol import MAX_RESPONSE, strict_json, validate_snapshot


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "testing/gui_api/run.py"
CORE_HOST = ROOT / "target/debug/wobbegong-client-core-host"
LABELS = {
    "gtk": {
        "create": "Create synthetic profile",
        "approve": "Simulate second-device approval",
        "unlock": "Unlock synthetic profile",
        "image": "Start cancellable image metadata",
        "document": "Start retry-path document metadata",
        "advance": "Advance one synthetic step",
        "cancel": "Cancel synthetic attachment",
        "retry": "Retry failed attachment once",
        "refresh": "Refresh fixed attachment state",
        "lock": "Lock and remove content",
    },
    "qt": {
        "create": "Create profile",
        "approve": "Approve second device",
        "unlock": "Unlock",
        "image": "Pick fixed image success path",
        "document": "Pick fixed document retry path",
        "advance": "Advance 2,500 basis points",
        "cancel": "Cancel synthetic attachment",
        "retry": "Retry failed attachment once",
        "refresh": "Refresh retained state",
        "lock": "Lock and redact",
    },
}


class _WindowTrace:
    def __init__(self, case: unittest.TestCase, backend: str, *, core_v4=False) -> None:
        self.case = case
        self.backend = backend
        self.request_id = 0
        self.generation = 0
        self.deadline = time.monotonic() + 90
        self.descendants = []
        self.cleaned = False
        case.assertTrue(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
                        "Linux pidfd supervision prerequisite missing")
        host = Path(os.environ.get("WOBBEGONG_RESPONSE_CORE_HOST", "")) if core_v4 else CORE_HOST
        self._require_executable(host)
        command = [sys.executable, "-B", str(RUNNER), "--allow-synthetic-ui",
                   "--backend", backend, "--gui-api-version", "2",
                   "--core-host", str(host)]
        if core_v4:
            case.assertEqual(backend, "gtk", "only the GTK experiment supports core v4")
            command = [sys.executable, "-B", str(ROOT / "testing/gui_api/run_gtk_v4.py"),
                       "--allow-synthetic-ui", "--gui-api-version", "2", "--core-host", str(host)]
        if backend == "qt":
            driver = Path(os.environ["WOBBEGONG_GUI_QT_DRIVER"])
            self._require_executable(driver)
            command.extend(["--qt-driver", str(driver)])
        try:
            self.child = subprocess.Popen(
                command, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
                bufsize=0,
            )
        except OSError:
            case.fail("GUI observation launcher could not start")
        case.addCleanup(self.cleanup)
        os.set_blocking(self.child.stdin.fileno(), False)
        os.set_blocking(self.child.stdout.fileno(), False)

    def _require_executable(self, path: Path) -> None:
        self.case.assertTrue(
            path.is_absolute() and not path.is_symlink() and path.is_file()
            and os.access(path, os.X_OK),
            "explicit regular GUI/core executable prerequisite missing",
        )

    def request(self, operation: str, target: str | None = None,
                *, deadline: float | None = None):
        self.request_id += 1
        self.case.assertLessEqual(self.request_id, 512, "GUI observation command budget exceeded")
        value = {"v": 2, "id": self.request_id, "op": operation}
        if target is not None:
            value["target"] = target
        data = json.dumps(value, separators=(",", ":")).encode("ascii") + b"\n"
        self.case.assertLessEqual(len(data), 4096, "GUI observation request exceeded bound")
        end = min(self.deadline, time.monotonic() + 8,
                  self.deadline if deadline is None else deadline)
        response = bytearray()
        remaining = memoryview(data)
        with selectors.DefaultSelector() as selector:
            selector.register(self.child.stdin, selectors.EVENT_WRITE)
            selector.register(self.child.stdout, selectors.EVENT_READ)
            while b"\n" not in response:
                timeout = end - time.monotonic()
                self.case.assertGreater(timeout, 0, "GUI observation response deadline exceeded")
                for key, _events in selector.select(timeout):
                    try:
                        if key.fileobj is self.child.stdin:
                            written = os.write(key.fd, remaining)
                            self.case.assertGreater(written, 0, "GUI observation request write failed")
                            remaining = remaining[written:]
                            if not remaining:
                                selector.unregister(self.child.stdin)
                        else:
                            chunk = os.read(key.fd, MAX_RESPONSE + 1 - len(response))
                            self.case.assertTrue(bool(chunk), "GUI observation reply ended early")
                            response.extend(chunk)
                            self.case.assertLessEqual(
                                len(response), MAX_RESPONSE, "GUI observation reply exceeded bound")
                    except BlockingIOError:
                        continue
                    except OSError:
                        self.case.fail("GUI observation pipe failed")
        self.case.assertFalse(bool(remaining), "GUI observation replied before request completion")
        self.case.assertTrue(
            response.endswith(b"\n") and response.count(b"\n") == 1,
            "GUI observation reply had extra or incomplete records",
        )
        try:
            reply = strict_json(bytes(response), MAX_RESPONSE)
        except Exception:
            raise AssertionError("GUI observation reply was not strict JSON") from None
        self.case.assertTrue(
            type(reply) is dict and set(reply) == {"v", "id", "ok", "result"}
            and type(reply["v"]) is int and reply["v"] == 2
            and type(reply["id"]) is int and reply["id"] == self.request_id
            and reply["ok"] is True,
            "GUI observation response envelope refused or malformed",
        )
        return reply["result"]

    def snapshot(self, operation="inspect", target=None, *, deadline=None):
        result = self.request(operation, target, deadline=deadline)
        try:
            view = validate_snapshot(result, api_version=2)
        except Exception:
            raise AssertionError("GUI observation snapshot was malformed") from None
        self.case.assertTrue(view["backend"] == self.backend, "GUI observation backend changed")
        self.case.assertGreater(view["generation"], self.generation,
                               "GUI observation generation did not advance")
        self.generation = view["generation"]
        return view

    def settled(self, view, deadline):
        while view["view"]["busy"]:
            remaining = deadline - time.monotonic()
            self.case.assertGreater(remaining, 0, "GUI observation action stayed busy")
            time.sleep(min(0.01, remaining))
            view = self.snapshot(deadline=deadline)
        return view

    def click(self, view, action):
        label = LABELS[self.backend].get(action, action)
        controls = [control for control in view["controls"]
                    if control["kind"] == "button" and control["enabled"]
                    and control["label"] == label]
        self.case.assertTrue(len(controls) == 1, "required normal GUI button was not unique/enabled")
        deadline = min(self.deadline, time.monotonic() + 8)
        return self.settled(self.snapshot("click", controls[0]["id"], deadline=deadline), deadline)

    def expect(self, view, expected):
        self.case.assertFalse(view["view"]["busy"], "GUI observation was not settled")
        self.case.assertTrue(view["view"]["attachment"] == expected,
                             "GUI attachment outcome did not match the fixed trace")

    def refresh(self, view, expected):
        refreshed = self.click(view, "refresh")
        self.expect(refreshed, expected)
        return refreshed

    def capture_descendants(self):
        """Pin only descendants of our still-owned launcher, including setsid cores.

        Read no command lines or environment. Recheck membership after opening
        each pidfd, so an exited/reused PID cannot authorize a later signal.
        The fixed fixtures create their complete driver/core chain at startup.
        """
        self.case.assertFalse(self.descendants, "owned processes were already captured")
        pending, seen = [(self.child.pid, None)], {self.child.pid}
        while pending:
            parent, parent_descriptor = pending.pop()
            self.case.assertTrue(self.child.poll() is None if parent_descriptor is None
                                 else not self.exited(parent_descriptor),
                                 "owned parent exited during capture")
            tasks = []
            with os.scandir(f"/proc/{parent}/task") as entries:
                for entry in entries:
                    self.case.assertLess(len(tasks), 128, "owned process task bound exceeded")
                    if entry.name.isdecimal():
                        tasks.append(entry.name)
            for task in tasks:
                path = Path(f"/proc/{parent}/task/{task}/children")
                try:
                    with path.open("rb") as stream:
                        raw = stream.read(4097)
                except FileNotFoundError:
                    continue  # A GTK worker can end during enumeration.
                self.case.assertLessEqual(len(raw), 4096, "owned child record exceeded bound")
                self.case.assertTrue(all(token.isdigit() for token in raw.split()),
                                     "owned child record malformed")
                for token in raw.split():
                    pid = int(token)
                    if pid in seen:
                        continue
                    self.case.assertLess(len(seen), 16, "owned descendant bound exceeded")
                    descriptor = os.pidfd_open(pid)
                    admitted = False
                    try:
                        with path.open("rb") as stream:
                            confirmed = stream.read(4097)
                        self.case.assertLessEqual(len(confirmed), 4096,
                                                  "owned child recheck exceeded bound")
                        self.case.assertIn(token, confirmed.split(), "owned child changed during capture")
                        self.case.assertTrue(self.child.poll() is None if parent_descriptor is None
                                             else not self.exited(parent_descriptor),
                                             "owned parent exited during child capture")
                        self.descendants.append(descriptor)
                        admitted = True
                    finally:
                        if not admitted:
                            os.close(descriptor)
                    seen.add(pid)
                    pending.append((pid, descriptor))
        self.case.assertGreaterEqual(len(self.descendants), 2 if self.backend == "qt" else 1,
                                     "owned core/driver chain was not captured")

    @staticmethod
    def exited(descriptor, timeout=0):
        with selectors.DefaultSelector() as selector:
            selector.register(descriptor, selectors.EVENT_READ)
            return bool(selector.select(timeout))

    def assert_descendants_exited(self):
        deadline = time.monotonic() + 5
        for descriptor in self.descendants:
            self.case.assertTrue(self.exited(descriptor, max(0, deadline - time.monotonic())),
                                 "owned GUI/core process did not exit")

    def run(self):
        capabilities = self.request("capabilities")
        self.case.assertTrue(capabilities == describe_backend(self.backend, api_version=2),
                             "GUI observation capability declaration changed")
        view = self.settled(self.snapshot(), min(self.deadline, time.monotonic() + 8))
        self.capture_descendants()
        absent, queued = {"status": "absent"}, {"status": "queued"}
        self.expect(view, absent)
        self.case.assertTrue(view["view"]["locked"], "fresh GUI fixture was not locked")
        for action in ("create", "approve"):
            view = self.click(view, action)
            self.expect(view, absent)
            self.case.assertTrue(view["view"]["locked"], "profile unlocked before explicit action")
        view = self.click(view, "unlock")
        self.case.assertFalse(view["view"]["locked"], "explicit synthetic unlock was not observed")
        self.expect(view, absent)
        view = self.click(view, "Select Synthetic general")
        self.expect(view, absent)
        view = self.click(view, "image")
        self.expect(view, queued)
        view = self.refresh(view, queued)
        for progress in (2500, 5000):
            view = self.click(view, "advance")
            self.expect(view, {"status": "in-progress", "progress_basis_points": progress})
        view = self.refresh(view, {"status": "in-progress", "progress_basis_points": 5000})
        view = self.click(view, "cancel")
        self.expect(view, {"status": "cancelled"})
        view = self.refresh(view, {"status": "cancelled"})
        view = self.click(view, "document")
        self.expect(view, queued)
        for progress in (2500, 5000, 7500):
            view = self.click(view, "advance")
            self.expect(view, {"status": "in-progress", "progress_basis_points": progress})
        failed = {"status": "failed", "failure_code": "synthetic-transient", "retryable": True}
        view = self.click(view, "advance")
        self.expect(view, failed)
        view = self.refresh(view, failed)
        view = self.click(view, "retry")
        self.expect(view, queued)
        for progress in (2500, 5000, 7500):
            view = self.click(view, "advance")
            self.expect(view, {"status": "in-progress", "progress_basis_points": progress})
        view = self.click(view, "advance")
        self.expect(view, {"status": "ready"})
        view = self.refresh(view, {"status": "ready"})
        # GTK disables its currently selected room: use the other fixed normal
        # room button, not direct controller invocation or a disabled-button bypass.
        view = self.click(view, "Select Synthetic accessibility")
        self.expect(view, absent)
        view = self.click(view, "image")
        self.expect(view, queued)
        view = self.click(view, "lock")
        self.expect(view, absent)
        self.case.assertTrue(view["view"]["locked"], "explicit lock was not observed")
        self.case.assertTrue(all(view["view"][field] == 0 for field in
                                ("room_count", "timeline_count", "search_count")),
                             "locked GUI fixture retained collection counts")
        self.case.assertTrue(self.request("close") == {"closed": True},
                             "GUI observation close response changed")
        try:
            self.child.wait(timeout=5)
            trailing = os.read(self.child.stdout.fileno(), MAX_RESPONSE + 1)
        except (OSError, subprocess.TimeoutExpired):
            raise AssertionError("GUI observation launcher did not close cleanly") from None
        self.case.assertEqual(self.child.returncode, 0, "GUI observation launcher failed")
        self.case.assertTrue(trailing == b"", "GUI observation launcher emitted trailing output")
        self.assert_descendants_exited()

    def forced_launcher_failure(self):
        view = self.settled(self.snapshot(), min(self.deadline, time.monotonic() + 8))
        self.capture_descendants()
        for action in ("create", "approve", "unlock", "Select Synthetic general", "image"):
            view = self.click(view, action)
        self.expect(view, {"status": "queued"})
        self.child.terminate()
        self.child.wait(timeout=5)
        self.assert_descendants_exited()

    def cleanup(self):
        if self.cleaned:
            return
        self.cleaned = True
        try:
            self.child.stdin.close()
            try:
                self.child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.child.terminate()
                try:
                    self.child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.child.kill()
                    try:
                        self.child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        raise AssertionError("owned GUI launcher was not reaped") from None
        finally:
            self.child.stdout.close()
            # The GTK core starts another session, so killpg(launcher) is not
            # enough. pidfds pin exact owned processes across PID reuse.
            remaining = []
            try:
                for descriptor in self.descendants:
                    if not self.exited(descriptor):
                        try:
                            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
                        except ProcessLookupError:
                            continue
                        remaining.append(descriptor)
                deadline = time.monotonic() + 2
                for descriptor in remaining:
                    if not self.exited(descriptor, max(0, deadline - time.monotonic())):
                        try:
                            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                deadline = time.monotonic() + 2
                for descriptor in remaining:
                    self.case.assertTrue(self.exited(descriptor, max(0, deadline - time.monotonic())),
                                         "owned GUI/core process could not be stopped")
            finally:
                for descriptor in self.descendants:
                    os.close(descriptor)
                self.descendants.clear()


@unittest.skipUnless(os.environ.get("WOBBEGONG_RUN_GUI_GTK_TEST") == "1",
                     "explicit own-window GTK opt-in required")
class GtkAttachmentObservationWindowTests(unittest.TestCase):
    def test_normal_gtk_buttons_publish_exact_v2_attachment_outcomes(self):
        _WindowTrace(self, "gtk").run()

    def test_terminated_gtk_launcher_leaves_no_running_owned_core(self):
        _WindowTrace(self, "gtk").forced_launcher_failure()


@unittest.skipUnless(os.environ.get("WOBBEGONG_GUI_QT_DRIVER"),
                     "explicit separately built Qt driver required")
class QtAttachmentObservationWindowTests(unittest.TestCase):
    def test_normal_qml_buttons_publish_exact_v2_attachment_outcomes(self):
        _WindowTrace(self, "qt").run()

    def test_terminated_qt_launcher_leaves_no_running_owned_driver_or_core(self):
        _WindowTrace(self, "qt").forced_launcher_failure()

    def test_driver_rejects_other_version_arguments_before_gui_startup(self):
        driver = Path(os.environ["WOBBEGONG_GUI_QT_DRIVER"])
        self.assertTrue(driver.is_absolute() and driver.is_file() and not driver.is_symlink())
        for arguments in ([], ["--unknown", "/unused"],
                          ["--core-host", "/unused", "--gui-api-version", "1"],
                          ["--core-host", "/unused", "--gui-api-version", "02"],
                          ["--core-host", "/unused", "--gui-api-version", "2", "extra"]):
            result = subprocess.run([str(driver), *arguments], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")


@unittest.skipUnless(os.environ.get("WOBBEGONG_RUN_GUI_GTK_V4_TEST") == "1",
                     "explicit own-window GTK v4 opt-in required")
class GtkV4AttachmentObservationWindowTests(unittest.TestCase):
    def test_response_owner_gtk_v4_buttons_publish_exact_gui_v2_outcomes(self):
        _WindowTrace(self, "gtk", core_v4=True).run()

    def test_terminated_gtk_v4_launcher_leaves_no_running_owned_core(self):
        _WindowTrace(self, "gtk", core_v4=True).forced_launcher_failure()


if __name__ == "__main__":
    unittest.main()
