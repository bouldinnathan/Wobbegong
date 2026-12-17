"""Python boundary for the separately built test-only Qt executable."""

import os
from pathlib import Path
import queue
import subprocess
import threading

try:
    from .protocol import GuiApiError, MAX_RESPONSE, ERRORS, strict_json, validate_snapshot, validate_api_version
except ImportError:
    from protocol import GuiApiError, MAX_RESPONSE, ERRORS, strict_json, validate_snapshot, validate_api_version


class QtAdapter:
    backend = "qt"

    def __init__(self, driver: Path, core_host: Path, *, api_version=1):
        validate_api_version(api_version, self.backend)
        self._api_version = api_version
        self._closed = False
        self._responses = queue.Queue(maxsize=1)
        for path in (driver, core_host):
            if not path.is_absolute() or path.is_symlink() or not path.is_file():
                raise GuiApiError("Unavailable")
        # These startup paths select trusted local fixture binaries, never API inputs.
        env = {key: os.environ[key] for key in (
            "PATH", "LANG", "LC_ALL", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
            "QT_QPA_PLATFORM", "QSG_RHI_BACKEND",
        ) if key in os.environ}
        command = [str(driver.resolve(strict=True)), "--core-host", str(core_host.resolve(strict=True))]
        if api_version == 2:
            command.extend(["--gui-api-version", "2"])
        self._child = subprocess.Popen(
            command,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd="/", env=env, close_fds=True,
        )
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self):
        while not self._closed:
            line = self._child.stdout.readline(MAX_RESPONSE + 1)
            try:
                self._responses.put(line, timeout=6)
            except queue.Full:
                return
            if not line or len(line) > MAX_RESPONSE or not line.endswith(b"\n"):
                return

    def _exchange(self, command):
        try:
            self._child.stdin.write(command.encode("ascii") + b"\n")
            self._child.stdin.flush()
            line = self._responses.get(timeout=6)
            if not line or not line.endswith(b"\n"):
                raise GuiApiError("Unavailable")
            value = strict_json(line, MAX_RESPONSE)
            if type(value) is not dict or type(value.get("ok")) is not bool:
                raise GuiApiError("DriverFailure")
            if not value["ok"]:
                if set(value) != {"ok", "error"} or value["error"] not in ERRORS:
                    raise GuiApiError("DriverFailure")
                raise GuiApiError(value["error"])
            if set(value) != {"ok", "result"}:
                raise GuiApiError("DriverFailure")
            return value["result"]
        except queue.Empty as error:
            raise GuiApiError("Timeout") from error
        except (OSError, ValueError) as error:
            raise GuiApiError("DriverFailure") from error

    def handle(self, request):
        if request["op"] not in {"inspect", "click", "choose"}:
            raise GuiApiError("Unsupported")
        command = request["op"]
        if command in {"click", "choose"}:
            command += " " + request["target"]
        if request["op"] == "choose":
            if request["value"] not in {"status", "attachment", "retry"}:
                raise GuiApiError("Unsupported")
            command += " " + request["value"]
        result = validate_snapshot(self._exchange(command), api_version=self._api_version)
        if result["backend"] != self.backend:
            raise GuiApiError("DriverFailure")
        return result

    def close(self):
        if self._closed:
            return
        self._closed = True
        child = self._child
        try:
            child.stdin.close()  # EOF requests normal Qt/controller teardown.
            child.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=2)
        finally:
            child.stdout.close()
            self._reader.join(timeout=0.2)
