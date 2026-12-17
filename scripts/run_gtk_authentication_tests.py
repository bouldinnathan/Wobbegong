#!/usr/bin/env python3
"""Own-build GTK/broker/PAM evidence in private namespaces, never a user launcher.

Only public dummy input and explicit own-build artifacts. Requires a trusted
toolchain/host and cooperating same-UID user; not a sandbox against those actors.
Fixtures are retained. No host PAM/account database or ambient desktop is used.
"""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import run_native_pam_tests as pam
from scripts import run_gtk_window_tests as window
from scripts import run_native_custody_tests as custody
from scripts.native_profile_launcher_namespace import _mapping, _private_mounts

DIRECT_CASES = ("normal", "unicode-edit", "wrong-password", "cancel", "window-close", "display-close", "oversize",
         "empty", "double-submit", "widget-peek", "widget-buffer", "reentrant-clear", "reentrant-ready",
         "reentrant-display", "deadline")
ABANDONMENT_CASES = ("abandon-confirm", "abandon-no-action", "abandon-early", "abandon-cancel",
                     "abandon-label", "abandon-markup", "abandon-display", "abandon-reparent", "abandon-enter")
ENTRY_CASES = ("entry-normal", "entry-wrong-password", "entry-window-close", "entry-display-close",
               "entry-cancel", "entry-deadline", "entry-early-exit", "entry-duplicate-start",
               "entry-wrong-program", "entry-wrong-worker", "entry-excess-fd", "entry-withheld",
               "entry-real-cancel", "entry-real-deadline")
ABANDONMENT_ENTRY_CASES = ("entry-abandon-confirm", "entry-abandon-legacy",
                          "entry-abandon-no-action", "entry-abandon-cancel")
ENTRY_CASES += ABANDONMENT_ENTRY_CASES
NATIVE_CASES = ("native-normal", "native-wrong-password", "native-cancel-ready",
                "native-lock-after-check", "native-account-after-check",
                "native-storage-after-check", "native-source-after-check",
                "native-retained-lock", "native-retained-account", "native-retained-storage",
                "native-retained-source", "native-retained-cancel")
COUNTER_CASES = tuple("counter-" + case for case in NATIVE_CASES) + (
    "counter-native-cooldown", "counter-native-expiry")
GTK_CONTENT_COMPOSITION_CASES = ("native-unlock-gtk-content", "native-unlock-gtk-content-lock",
                                 "native-unlock-gtk-content-source", "native-unlock-gtk-content-display",
                                 "native-unlock-gtk-content-display-stepped", "native-unlock-gtk-content-catalogue",
                                 "native-unlock-gtk-content-messages", "native-unlock-gtk-content-expiry",
                                 "native-unlock-gtk-content-manual-lock", "native-unlock-gtk-content-literal",
                                 "native-unlock-gtk-content-expiry-paint")
RECOVERED_REOPEN_COMPOSITION_CASES = (
    "native-unlock-gtk-recovered-abandonment-before-write-reopen",
    "native-unlock-gtk-recovered-abandonment-after-write-reopen")
GTK_ABANDONMENT_COMPOSITION_CASES = ("native-unlock-gtk-abandonment",) + RECOVERED_REOPEN_COMPOSITION_CASES
GTK_CONTACT_COMPOSITION_CASES = ("native-unlock-gtk-contact", "native-unlock-gtk-contact-cancel",
    "native-unlock-gtk-contact-expiry", "native-unlock-gtk-contact-source",
    "native-unlock-gtk-contact-display-stepped", "native-unlock-gtk-contact-send")
GTK_COMPOSITION_CASES = ("native-unlock-gtk", "native-unlock-gtk-lock",
                         "native-unlock-gtk-display-close", "native-unlock-gtk-reentrant-display",
                         "native-unlock-gtk-manual-lock", "native-unlock-gtk-manual-lock-display",
                         "native-unlock-gtk-manual-lock-display-stepped",
                         "native-unlock-gtk-reunlock", "native-unlock-gtk-reunlock-cooldown",
                         "native-unlock-gtk-display-close-stepped", "native-unlock-gtk-reentrant-display-stepped") + GTK_CONTENT_COMPOSITION_CASES + GTK_ABANDONMENT_COMPOSITION_CASES + GTK_CONTACT_COMPOSITION_CASES
INVITATION_COMPOSITION_CASES = (
    "native-unlock-content-invitation-offer", "native-unlock-content-invitation-response",
    "native-unlock-content-invitation-cancel", "native-unlock-content-invitation-source")
CONTENT_COMPOSITION_CASES = ("native-unlock-content", "native-unlock-content-catalogue", "native-unlock-content-lock",
                             "native-unlock-content-source", "native-unlock-content-journal") + INVITATION_COMPOSITION_CASES
ABANDONMENT_COMPOSITION_CASES = ("native-unlock-abandonment", "native-unlock-abandonment-cooldown")
RECOVERED_ABANDONMENT_COMPOSITION_CASES = (
    "native-unlock-recovered-abandonment", "native-unlock-recovered-abandonment-cooldown",
    "native-unlock-recovered-abandonment-before-write", "native-unlock-recovered-abandonment-after-write")
COMPOSITION_CASES = ("native-unlock", "native-unlock-lock", "native-unlock-storage",
                     "native-unlock-account", "native-unlock-source", "native-unlock-idle",
                     "native-unlock-cancel", "native-unlock-missing-key") + GTK_COMPOSITION_CASES + CONTENT_COMPOSITION_CASES + ABANDONMENT_COMPOSITION_CASES + RECOVERED_ABANDONMENT_COMPOSITION_CASES
COUNTER_CASES += tuple("counter-" + case for case in COMPOSITION_CASES)
CASES = DIRECT_CASES + ENTRY_CASES + NATIVE_CASES + COUNTER_CASES + ABANDONMENT_CASES
SENTINEL = b"wobbegong-owned-gtk-authentication-v1\n"
COMPLETE = b"owned GTK authentication case passed; direct child reaped\n"
ENTRY_COMPLETE = b"owned inherited authentication case passed; direct prompt child reaped\n"
NATIVE_COMPLETE = b"owned native credential composition passed; exact direct children reaped\n"
NATIVE_TEST = ("integration_evidence::first_device::native_custody::lifecycle::logind::"
               "fixture_tests::unlock_context_tests::prompt_join::"
               "native_credential_composition_in_owned_namespace")
COUNTER_COMPLETE = b"owned counter/native credential composition passed; exact children and worker joined\n"
COUNTER_TEST = ("integration_evidence::native_authentication_attempts::peer::encrypted::"
                "client_tests::credential_composition::native_counter_and_credentials_in_owned_namespace")
LIBRARY_LIMIT = 160
GTK_TOTAL_LIMIT = 512 * 1024 * 1024
NATIVE_TEST_BINARY_LIMIT = 192 * 1024 * 1024
require = pam.require

FONT_PATHS = (
    Path("/usr/share/fonts/liberation/LiberationSans-Regular.ttf"),
    Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
)


def fixture_font() -> Path:
    """Select a fixed distribution path; the existing public copier validates it.

    Only absence permits fallback. A present but invalid/inaccessible first
    candidate must fail, not silently select a different artifact.
    """
    for path in FONT_PATHS:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        return path
    raise ValueError("synthetic GTK font fixture refused")


def libraries(output: bytes) -> set[Path]:
    """Explicit larger GUI closure, without changing the existing PAM runner cap."""
    paths = set()
    for line in output.decode("ascii").splitlines():
        if re.fullmatch(r"\s*linux-vdso\.so\.1 \(0x[0-9a-f]+\)", line):
            continue
        names = pam.libraries((line + "\n").encode("ascii"))
        require(not any(name in paths for name in names))
        paths.update(names)
        require(len(paths) <= LIBRARY_LIMIT)
    require(bool(paths))
    return paths


def validate_inputs(binary: Path, worker: Path, helper: Path, prompt: Path | None = None,
                    native: Path | None = None, peer: Path | None = None) -> None:
    build = (pam.REPO / "target/debug").resolve()
    require(binary == build / "wobbegong-gtk-authentication-prompt-fixture")
    require(worker == build / "wobbegong-native-authentication-worker")
    require(helper == build / "wobbegong-client-exec-evidence")
    require(prompt is None or prompt == build / "wobbegong-authentication-prompt")
    require((native is None) == (peer is None))
    if native is not None:
        require(native.parent == build / "deps"
                and re.fullmatch(r"wobbegong_secure_endpoint-[0-9a-f]{16}", native.name) is not None)
        require(peer in (build / "wobbegong-client-unlock-context-peer-fixture",
                         build / "wobbegong-gtk-profile-peer-fixture",
                         build / "wobbegong-client-supervised-abandonment-peer-fixture"))


def validate_counter_root(case: str, counter_root: Path | None, uid: int) -> None:
    require((case in COUNTER_CASES) == (counter_root is not None))
    if counter_root is not None:
        info = counter_root.lstat()
        require(counter_root.parent == pam.REPO / "target" and counter_root.resolve() == counter_root
                and re.fullmatch(r"wbg-gtk-attempt\.[A-Za-z0-9_]+", counter_root.name) is not None
                and stat.S_ISDIR(info.st_mode) and info.st_uid == uid
                and stat.S_IMODE(info.st_mode) == 0o700 and not any(counter_root.iterdir()))


def stage_invitation_root(root: Path, uid: int, gid: int) -> None:
    """Fixed public assertion data only; never a native admission input."""
    require(root.is_absolute() and root.resolve() == root and root.is_dir())
    with (root / "native-invitation-root").open("xb") as stream:
        os.fchown(stream.fileno(), uid, gid)
        os.fchmod(stream.fileno(), 0o600)


def child(stage: Path, uid: int, gid: int, case: str, namespaces: list[str],
          counter_root: Path | None = None) -> None:
    require(os.getpid() == 1 and os.getuid() == 0 and os.getgid() == 0 and case in CASES)
    require(len(namespaces) == 4)
    for kind, original in zip(("user", "mnt", "pid", "net"), namespaces):
        require(os.readlink(f"/proc/self/ns/{kind}") != original)
    for kind, identity in (("uid", uid), ("gid", gid)):
        with open(f"/proc/self/{kind}_map", encoding="ascii") as stream:
            _mapping(stream.read(1025), identity)
    with open("/proc/self/mountinfo", encoding="ascii") as stream:
        _private_mounts(stream.read(2 * 1024 * 1024 + 1))
    validate_counter_root(case, counter_root, uid)
    require(stage.parent == Path("/tmp") and re.fullmatch(r"wobbegong-gtk-authentication\.[A-Za-z0-9_]+", stage.name) is not None)
    root = stage / "root"
    runtime = stage / "runtime"
    for path in (stage, root, runtime):
        info = path.lstat()
        require(path.resolve() == path and stat.S_ISDIR(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700)
    socket = (runtime / "wayland-0").lstat()
    require(stat.S_ISSOCK(socket.st_mode) and socket.st_uid == uid)
    require((root / "synthetic-gtk-authentication-root").read_bytes() == SENTINEL)
    require((root / "etc/pam.d/wobbegong-local-auth-v1").read_bytes() == pam.POLICY)
    require(not (root / "etc/passwd").exists() and not (root / "etc/shadow").exists())
    items = list(root.rglob("*"))
    require(len(items) <= 512)
    for path in [root, *items]:
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode) and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)))
        os.chown(path, 0, 0)
    root.chmod(0o755)
    (root / "tmp").chmod(0o1777)
    (root / "usr/bin/unix_chkpwd").chmod(0o4755)
    (root / "etc/passwd").write_text(f"fixture:x:{uid}:{gid}:public fixture:/:/not-installed\n", encoding="ascii")
    (root / "etc/group").write_text(f"fixture:x:{gid}:\n", encoding="ascii")
    (root / "etc/nsswitch.conf").write_text("passwd: files\ngroup: files\n", encoding="ascii")
    (root / "pam-events").write_bytes(b"")
    os.chown(root / "pam-events", uid, gid)
    (root / "pam-events").chmod(0o600)
    native_case = case.removeprefix("counter-")
    native_mode = case in NATIVE_CASES + COUNTER_CASES
    prompt_case = {"native-wrong-password": "entry-wrong-password",
                   "native-cancel-ready": "entry-cancel"}.get(native_case, "entry-native-gated") if native_mode else case
    (root / "prompt-case").write_text(prompt_case, encoding="ascii")
    (root / "prompt-case").chmod(0o444)
    (root / "prompt-step").write_bytes(b"")
    os.chown(root / "prompt-step", uid, gid)
    (root / "prompt-step").chmod(0o600)
    if native_mode:
        (root / "native-case").write_text(native_case, encoding="ascii")
        (root / "native-case").chmod(0o444)
        for name in ("native-peer-step", "native-peer-phase", "native-peer-timing", "native-display-loss", "prompt-release"):
            (root / name).write_bytes(b"")
            os.chown(root / name, uid, gid)
            (root / name).chmod(0o600)
        if native_case in INVITATION_COMPOSITION_CASES:
            stage_invitation_root(root, uid, gid)
        if native_case in GTK_CONTACT_COMPOSITION_CASES:
            for name in ("contact-round", *(f"contact-{round_name}-{kind}"
                    for round_name in ("first", "second") for kind in ("invite", "history", "code"))):
                (root / name).write_bytes(b"")
                os.chown(root / name, uid, gid)
                (root / name).chmod(0o600)
        if native_case == "native-unlock-gtk-contact-send":
            (root / "contact-send-peer").write_bytes(b"")
            os.chown(root / "contact-send-peer", uid, gid)
            (root / "contact-send-peer").chmod(0o600)
    if case in COUNTER_CASES:
        # Created only after mapped identities/private namespaces were checked.
        # The test's root service owns this ledger; the GUI remains nonroot.
        (root / "attempts").mkdir(mode=0o755)
        os.chown(counter_root, 0, 0)
        counter_root.chmod(0o755)
        # The persistent ledger refuses tmpfs. Bind only this fresh owned
        # repository-filesystem directory, not an ambient service/state path.
        pam.capture(["/usr/bin/mount", "--bind", str(counter_root), str(root / "attempts")], 5)
        pam.capture(["/usr/bin/mount", "-o", "remount,bind,rw,nosuid,nodev,noexec", str(root / "attempts")], 5)
    if native_case in COMPOSITION_CASES:
        owned_custody = stage / "custody"
        info = owned_custody.lstat()
        bus = (owned_custody / "bus").lstat()
        require(owned_custody.resolve() == owned_custody and stat.S_ISDIR(info.st_mode)
                and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700
                and stat.S_ISSOCK(bus.st_mode) and bus.st_uid == uid)
        (root / "custody").mkdir(mode=0o755)
        pam.capture(["/usr/bin/mount", "--bind", str(owned_custody), str(root / "custody")], 5)
        pam.capture(["/usr/bin/mount", "-o", "remount,bind,ro,nosuid,nodev,noexec", str(root / "custody")], 5)
    pam.capture(["/usr/bin/mount", "-t", "proc", "-o", "nosuid,nodev,noexec", "proc", str(root / "proc")], 5)
    pam.capture(["/usr/bin/mount", "--bind", str(runtime), str(root / "display")], 5)
    pam.capture(["/usr/bin/mount", "-o", "remount,bind,ro,nosuid,nodev,noexec", str(root / "display")], 5)
    null = root / "dev/null"
    null.touch(mode=0o600, exist_ok=False)
    pam.capture(["/usr/bin/mount", "--bind", "/dev/null", str(null)], 5)
    os.chroot(root)
    os.chdir("/")
    os.setgroups([])
    if case in COUNTER_CASES:
        os.execve("/native/deps/native-test",
                  ["/native/deps/native-test", COUNTER_TEST, "--exact", "--ignored", "--nocapture", "--test-threads=1"],
                  {"PATH": "/usr/bin", "WOBBEGONG_ATTEMPT_PEER_FIXTURE_ROOT": "/attempts"})
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    environment = {"WAYLAND_DISPLAY": "/display/wayland-0"}
    if case in NATIVE_CASES:
        os.execve("/native/deps/native-test",
                  ["/native/deps/native-test", NATIVE_TEST, "--exact", "--ignored", "--nocapture", "--test-threads=1"],
                  {**environment, "PATH": "/usr/bin", "WOBBEGONG_RUN_LOGIND_FIXTURE_TEST": "1"})
    else:
        os.execve("/test", ["/test", case], environment)


def stage_contact_settings(root: Path, total: int) -> int:
    """GTK's real file chooser requires distribution GSettings schema data."""
    source = Path("/usr/share/glib-2.0/schemas/gschemas.compiled")
    size = source.stat().st_size
    require(0 < size <= pam.FILE_LIMIT and 0 <= total <= GTK_TOTAL_LIMIT - size)
    copied = pam.copy_regular(source, root / source.relative_to("/"), 0o444, public=True)
    require(copied == size and total + copied <= GTK_TOTAL_LIMIT)
    return total + copied


def stage_files(root: Path, binary: Path, worker: Path, helper: Path, prompt: Path | None = None,
                native: Path | None = None, peer: Path | None = None, *, host: Path | None = None,
                contact_prompt: Path | None = None) -> None:
    for directory in ("etc/pam.d", "etc/fonts", "usr/lib/security", "usr/bin", "proc", "dev", "display", "tmp"):
        (root / directory).mkdir(parents=True, mode=0o755, exist_ok=True)
    module = root / "usr/lib/security/pam_unix.so"
    pam.capture(["/usr/bin/gcc", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror", "-Wl,-z,relro,-z,now",
                 "-o", str(module), str(pam.REPO / "testing/native_pam_transaction/module.c"), "-lpam"], 20)
    module.chmod(0o700)
    inputs = libraries(pam.capture(["/usr/bin/ldd", str(module)], 10))
    module.chmod(0o644)
    total = module.stat().st_size
    binaries = [(binary, "test", pam.FILE_LIMIT),
                (worker, "worker", pam.FILE_LIMIT),
                (helper, "exec-helper", pam.FILE_LIMIT),
                (helper, "usr/bin/unix_chkpwd", pam.FILE_LIMIT)]
    if prompt is not None:
        binaries.append((prompt, "prompt", pam.FILE_LIMIT))
    if host is not None:
        binaries.append((host, "host", pam.FILE_LIMIT))
    if contact_prompt is not None:
        binaries.append((contact_prompt, "contact-prompt", pam.FILE_LIMIT))
    if native is not None:
        require(peer is not None)
        (root / "native/deps").mkdir(parents=True, mode=0o755)
        binaries.extend(((native, "native/deps/native-test", NATIVE_TEST_BINARY_LIMIT),
                         (peer, "native/wobbegong-client-unlock-context-peer-fixture", pam.FILE_LIMIT),
                         (Path("/usr/bin/dbus-daemon"), "usr/bin/dbus-daemon", pam.FILE_LIMIT)))
        (root / "etc/machine-id").write_text("00000000000000000000000000000001\n", encoding="ascii")
    for source, name, file_limit in binaries:
        require(total + source.stat().st_size <= GTK_TOTAL_LIMIT)
        total += pam.copy_regular(source, root / name, 0o555,
                                  public=source == Path("/usr/bin/dbus-daemon"),
                                  max_bytes=file_limit)
        inputs.update(libraries(pam.capture(["/usr/bin/ldd", str(source)], 10)))
        require(len(inputs) <= LIBRARY_LIMIT)
    for path in sorted(inputs):
        require(total + path.stat().st_size <= GTK_TOTAL_LIMIT)
        total += pam.copy_regular(path, root / path.relative_to("/"), 0o555, public=True)
    font = fixture_font()
    require(total + font.stat().st_size <= GTK_TOTAL_LIMIT)
    total += pam.copy_regular(font, root / "usr/share/fonts/fixture.ttf", 0o444, public=True)
    if contact_prompt is not None:
        total = stage_contact_settings(root, total)
    (root / "etc/fonts/fonts.conf").write_text('<fontconfig><dir>/usr/share/fonts</dir><cachedir>/tmp/font-cache</cachedir></fontconfig>\n', encoding="ascii")
    (root / "synthetic-gtk-authentication-root").write_bytes(SENTINEL)
    (root / "etc/pam.d/wobbegong-local-auth-v1").write_bytes(pam.POLICY)
    (root / "etc/pam.d/wobbegong-local-auth-v1").chmod(0o644)


def validate_output(output: bytes, case: str) -> None:
    require(case in CASES)
    native_mode = case in NATIVE_CASES + COUNTER_CASES
    complete = (COUNTER_COMPLETE if case in COUNTER_CASES else NATIVE_COMPLETE if case in NATIVE_CASES
                else ENTRY_COMPLETE if case in ENTRY_CASES else COMPLETE)
    require(output.count(complete) == 1)
    require(not any(other in output for other in (COMPLETE, ENTRY_COMPLETE, NATIVE_COMPLETE, COUNTER_COMPLETE)
                    if other != complete))
    if native_mode:
        test = COUNTER_TEST if case in COUNTER_CASES else NATIVE_TEST
        # The counter fixture reports absent send-capacity diagnostics even for
        # authentication-only cases. Admit that single fixed record here, never
        # arbitrary child output or malformed/inconsistent capacity evidence.
        diagnostic = (rb"(?:native-send-preparation-capacity-observation=absent\n)?"
                      if case in COUNTER_CASES else b"")
        expected = (rb"\nrunning 1 test\ntest " + re.escape(test.encode()) + rb" \.\.\. "
                    + diagnostic + re.escape(complete) + rb"ok\n\ntest result: ok\. 1 passed; 0 failed; 0 ignored; "
                    rb"0 measured; [0-9]+ filtered out; finished in [0-9]+\.[0-9]+s\n\n")
        require(re.fullmatch(expected, output) is not None)
    else:
        require(output.endswith(complete))
    require(not any(marker in output for marker in (b"CRITICAL", b"ERROR", b"assertion", b"panicked")))


def start_custody(stage: Path):
    """Own one memory-only encrypted service and bus; never an ambient keyring."""
    root = stage / "custody"
    root.mkdir(mode=0o700)
    for name in ("data", "config", "cache", "state", "runtime", "tests"):
        (root / name).mkdir(mode=0o700)
    (root / "private-marker").write_text(custody.MARKER_TEXT, encoding="ascii")
    (root / "private-marker").chmod(0o600)
    config = custody._write_bus_config(root)
    environment = {key: value for key, value in custody._private_env(root, root / "tests", True).items()
                   if key.startswith(("XDG_", "WOBBEGONG_"))}
    environment.update(PATH="/usr/bin", DBUS_SESSION_BUS_ADDRESS=f"unix:path={root / 'bus'}")
    bus = service = None
    try:
        bus = subprocess.Popen(["/usr/bin/dbus-daemon", "--nofork", f"--config-file={config}"],
                               env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
        end = time.monotonic() + 5
        window._ready(bus, root / "bus", end)
        service = subprocess.Popen([sys.executable, str(Path(__file__).with_name("native_secret_service_fixture.py")), str(root)],
                                   env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
        while True:
            require(time.monotonic() < end and window._observe(bus) is None and window._observe(service) is None)
            ready = pam.capture(["/usr/bin/gdbus", "call", "--address", environment["DBUS_SESSION_BUS_ADDRESS"],
                                 "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus",
                                 "--method", "org.freedesktop.DBus.NameHasOwner", "org.freedesktop.secrets"], 1)
            require(time.monotonic() < end and len(ready) <= 32
                    and window._observe(bus) is None and window._observe(service) is None)
            if ready == b"(true,)\n":
                return bus, service
            require(ready == b"(false,)\n")
            time.sleep(0.02)
    except BaseException:
        try:
            window._stop(service)
        finally:
            window._stop(bus)
        raise


def run(binary: Path, worker: Path, helper: Path, prefix: Path, case: str, prompt: Path | None = None,
        native: Path | None = None, peer: Path | None = None, *, host: Path | None = None,
        contact_prompt: Path | None = None) -> None:
    require(os.getuid() != 0 and sys.platform == "linux" and case in CASES)
    validate_inputs(binary, worker, helper, prompt, native, peer)
    require((case in NATIVE_CASES + COUNTER_CASES) == (native is not None))
    require(case not in NATIVE_CASES + COUNTER_CASES or prompt is None)
    require(not case.startswith("entry-real-") or prompt is not None)
    abandonment = case.removeprefix("counter-") in ABANDONMENT_COMPOSITION_CASES + GTK_ABANDONMENT_COMPOSITION_CASES + RECOVERED_ABANDONMENT_COMPOSITION_CASES
    require(abandonment == (host is not None))
    require(host is None or host == (pam.REPO / "target/debug/wobbegong-authentication-ceremony-host").resolve())
    contact = case.removeprefix("counter-") in GTK_CONTACT_COMPOSITION_CASES
    require(contact == (contact_prompt is not None))
    require(contact_prompt is None or (case in COUNTER_CASES
            and contact_prompt == (pam.REPO / "target/debug/wobbegong-gtk-contact-comparison-fixture").resolve()))
    if native is not None:
        expected = ("wobbegong-gtk-profile-peer-fixture"
                    if case.removeprefix("counter-") in GTK_COMPOSITION_CASES
                    else "wobbegong-client-supervised-abandonment-peer-fixture" if abandonment
                    else "wobbegong-client-unlock-context-peer-fixture")
        require(peer.name == expected)
    stage = Path(tempfile.mkdtemp(prefix="wobbegong-gtk-authentication.", dir="/tmp"))
    root = stage / "root"
    runtime = stage / "runtime"
    root.mkdir(mode=0o700)
    runtime.mkdir(mode=0o700)
    if abandonment:
        stage_files(root, binary, worker, helper, prompt, native, peer, host=host)
    elif contact:
        stage_files(root, binary, worker, helper, prompt, native, peer, contact_prompt=contact_prompt)
    else:
        stage_files(root, binary, worker, helper, prompt, native, peer)
    counter_root = (Path(tempfile.mkdtemp(prefix="wbg-gtk-attempt.", dir=pam.REPO / "target"))
                    if case in COUNTER_CASES else None)
    compositor = custody_bus = custody_service = None
    try:
        if case.removeprefix("counter-") in COMPOSITION_CASES:
            custody_bus, custody_service = start_custody(stage)
        command, environment = window._commands(prefix, runtime)
        compositor = subprocess.Popen(command, cwd=runtime, env=environment, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
        window._ready(compositor, runtime / "wayland-0", time.monotonic() + 5)
        namespaces = [os.readlink(f"/proc/self/ns/{kind}") for kind in ("user", "mnt", "pid", "net")]
        command = ["/usr/bin/unshare", "--user", "--map-auto", "--map-current-user", "--mount", "--mount-proc",
                              "--pid", "--net", "--fork", "--kill-child", "--propagation", "private", "--setuid", "0", "--setgid", "0",
                              "/usr/bin/python3", "-B", str(Path(__file__).resolve()), "--namespace-child", str(stage),
                   str(os.getuid()), str(os.getgid()), case, *namespaces]
        if counter_root is not None:
            command.extend(("--counter-root", str(counter_root)))
        # Two successful ceremonies wait out the real counter cooldown. The new
        # content scripts have multiple serialized page/ACK exchanges. Existing
        # fixture caps and every runtime request/cancellation deadline stay fixed.
        seconds = (105 if contact else
                   265 if case.removeprefix("counter-") in RECOVERED_REOPEN_COMPOSITION_CASES else
                   195 if case.removeprefix("counter-") in RECOVERED_ABANDONMENT_COMPOSITION_CASES else
                   105 if abandonment else
                   65 if case == "counter-native-unlock-gtk-reunlock" else
                   45 if case.removeprefix("counter-") in CONTENT_COMPOSITION_CASES + GTK_CONTENT_COMPOSITION_CASES else 25)
        # Development diagnostic only: never set for an acceptance run.
        if os.environ.get("WOBBEGONG_DIAG_RUNNER_SECONDS"):
            seconds = int(os.environ["WOBBEGONG_DIAG_RUNNER_SECONDS"])
        output = pam.capture(command, seconds)
        validate_output(output, case)
        require(window._observe(compositor) is None)
        if custody_bus is not None:
            require(window._observe(custody_bus) is None and window._observe(custody_service) is None)
    finally:
        try:
            window._stop(compositor)
        finally:
            if custody_bus is not None:
                try:
                    window._stop(custody_service)
                finally:
                    window._stop(custody_bus)
    print(f"{case}: owned GTK/broker/PAM checks and exact child cleanup passed")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-binary", type=Path)
    parser.add_argument("--worker", type=Path)
    parser.add_argument("--exec-helper", type=Path)
    parser.add_argument("--prompt-binary", type=Path)
    parser.add_argument("--native-test-binary", type=Path)
    parser.add_argument("--context-peer", type=Path)
    parser.add_argument("--credential-host", type=Path)
    parser.add_argument("--contact-prompt-fixture", type=Path)
    parser.add_argument("--weston-prefix", type=window._prefix)
    parser.add_argument("--case", choices=CASES, default="normal")
    parser.add_argument("--namespace-child", nargs=8, help=argparse.SUPPRESS)
    parser.add_argument("--counter-root", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.namespace_child:
        require(not any((args.test_binary, args.worker, args.exec_helper, args.weston_prefix,
                         args.prompt_binary, args.native_test_binary, args.context_peer, args.credential_host,
                         args.contact_prompt_fixture)))
        stage, uid, gid, case, *namespaces = args.namespace_child
        child(Path(stage), int(uid), int(gid), case, namespaces, args.counter_root)
    else:
        require(args.counter_root is None)
        require(all((args.test_binary, args.worker, args.exec_helper, args.weston_prefix)))
        run(args.test_binary.absolute(), args.worker.absolute(), args.exec_helper.absolute(), args.weston_prefix, args.case,
            args.prompt_binary.absolute() if args.prompt_binary is not None else None,
            args.native_test_binary.absolute() if args.native_test_binary is not None else None,
            args.context_peer.absolute() if args.context_peer is not None else None,
            host=args.credential_host.absolute() if args.credential_host is not None else None,
            **({"contact_prompt": args.contact_prompt_fixture.absolute()}
               if args.contact_prompt_fixture is not None else {}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError, window.FixtureError):
        print("synthetic GTK authentication refused; no acceptance claimed", file=sys.stderr)
        raise SystemExit(1) from None
