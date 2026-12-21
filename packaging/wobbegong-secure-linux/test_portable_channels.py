"""Exercise signed Linux withdrawal metadata and isolated portable updates."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
CURL = """#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
    case "$1" in
        "$BASE"/*) source=/feed/${1#"$BASE"/} ;;
        -o|--output) shift; output=$1 ;;
        https://*|http://*) exit 1 ;;
    esac
    shift
done
case "$source" in *.pkg.tar.zst*) : >"$HOME/package-fetch" ;; esac
exec cp -- "$source" "$output"
"""

# The staged programs must share one fresh profile, never the installed data.
STARTUP = """#!/usr/bin/python3 -I
import os, sys
from pathlib import Path

args = sys.argv[1:]
if args == ["--help"]:
    sys.exit(0)
home = Path(os.environ["HOME"])
assert home.is_absolute() and home != Path("/home/user")
assert not any(key.startswith("WBG_") for key in os.environ)
pos = args.index("--data-dir")
data = Path(args[pos + 1])
assert data == home / "data" and not data.is_symlink()
del args[pos:pos + 2]
port = data / "ready-port"
if Path(sys.argv[0]).name == "wbg":
    number = int(port.read_text())
    if args == ["status"]:
        print('{"unlocked":false,"vault_exists":false}')
    elif args == ["ui", "url", "--port"]:
        print(number)
    else:
        sys.exit(1)
else:
    from http.server import BaseHTTPRequestHandler
    from socketserver import TCPServer

    assert args == ["--offline", "--no-open", "--ui-port", "0"]
    data.mkdir(mode=0o700, exist_ok=True)
    assert not any(data.iterdir())

    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<!doctype html><html><title>Wobbegong</title></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with TCPServer(("127.0.0.1", 0), Page) as server:
        port.write_text(str(server.server_address[1]))
        server.serve_forever()
"""


def gpg(*args):
    return subprocess.check_output(["gpg", "--batch", "--yes", "--quiet", *args], timeout=10)


def signer(name):
    uid = f"Fixture <{name}@example.invalid>"
    gpg("--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", uid, "ed25519", "sign", "0")
    records = gpg("--with-colons", "--list-keys", uid).decode().splitlines()
    return next(row.split(":")[9] for row in records if row.startswith("fpr:"))


def signed_package(folder, version, key, license_text="fixture", *, broken=False):
    folder.mkdir(parents=True, exist_ok=True)
    package = folder / f"wobbegong-{version}-x86_64.pkg.tar.zst"
    release, revision = version.split("-")
    files = {
        ".PKGINFO": f"pkgname = wobbegong\npkgver = {version}\narch = x86_64\n",
        "usr/share/doc/wobbegong/build.json": json.dumps({
            "architecture": "x86_64", "release_version": release, "package_release": int(revision),
            "elf_glibc_minimum": "2.17", "pinned_remote_relays": True,
        }),
        "usr/share/doc/wobbegong/THIRD_PARTY_NOTICES.txt": "fixture",
        "usr/share/licenses/wobbegong/LICENSE": license_text,
    }
    help_only = '#!/bin/sh\n[ "$1" = --help ]\n'
    files["usr/bin/wobbegong"] = help_only if broken else STARTUP
    files["usr/bin/wbg"] = STARTUP
    files["usr/bin/wbgd"] = help_only
    plain = io.BytesIO()
    with tarfile.open(fileobj=plain, mode="w") as tar:
        for name, text in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(text.encode())
            tar.addfile(entry, io.BytesIO(text.encode()))
    package.write_bytes(subprocess.check_output(["zstd", "-qc"], input=plain.getvalue(), timeout=5))
    gpg("--local-user", key, "--detach-sign", "--output", str(package) + ".sig", package)
    return package


class StableWithdrawal(unittest.TestCase):
    def test_pause_stable_stages_only_signed_empty_feeds_and_portable_pause(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        keys = root / "keys"
        keys.mkdir(0o700)
        self.enterContext(patch.dict(os.environ, GNUPGHOME=str(keys)))
        self.addCleanup(subprocess.run, ["gpgconf", "--kill", "gpg-agent"], capture_output=True, timeout=5)
        stable = signer("stable")
        (root / "install-release.sh").write_text(f"publisher='{stable}'\n")
        with patch.object(sys, "path", [str(HERE), *sys.path]):
            main = runpy.run_path(str(HERE / "stage-release.py"))["main"]
        output = root / "pause"

        def stage(*extra, key=stable, version="0.1.6-1"):
            args = ["stage-release.py", "--pause-stable-through", version, "--signing-key", key,
                    "--output-dir", str(output), *extra]
            with patch.dict(main.__globals__, PACKAGE_DIR=root), patch.object(sys, "argv", args):
                main()

        for options in (["--portable-preview"], ["--archive", "archive"], ["--package-release", "2"],
                        ["--renew-portable-index", "package"], ["--pause-portable-through", "0.1.6-1"]):
            with self.subTest(options=options), patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit):
                stage(*options)
            self.assertFalse(output.exists())
        with self.assertRaisesRegex(SystemExit, "pin the package signing key"):
            stage(key="A" * 40)
        with patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit):
            stage(version="0.1.6-0")
        self.assertFalse(output.exists())
        stage()

        def verify(*paths):
            status = gpg("--no-auto-key-retrieve", "--status-fd", "1", "--verify", *paths)
            self.assertIn(f"[GNUPG:] VALIDSIG {stable} ".encode(), status)

        feed = output / "feed"
        suite = feed / "apt/dists/stable"
        verify(suite / "InRelease")
        release = (suite / "Release").read_bytes()
        self.assertEqual(gpg("--no-auto-key-retrieve", "--decrypt", suite / "InRelease"), release)
        index = suite / "main/binary-amd64/Packages"
        self.assertEqual(index.read_bytes(), b"")
        self.assertEqual(gzip.decompress(index.with_suffix(".gz").read_bytes()), b"")
        for path in (index, index.with_suffix(".gz")):
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            self.assertIn(f" {digest} {len(data)} {path.relative_to(suite)}\n".encode(), release)
            self.assertEqual((path.parent / "by-hash/SHA256" / digest).read_bytes(), data)

        arch = feed / "arch/x86_64"
        for name in ("wobbegong.db", "wobbegong.files"):
            with tarfile.open(arch / name, "r:gz") as archive:
                self.assertEqual(archive.getnames(), [])
            verify(arch / (name + ".sig"), arch / name)
            for suffix in ("", ".sig"):
                alias, original = arch / (name + suffix), arch / (name + ".tar.gz" + suffix)
                self.assertFalse(alias.is_symlink() or original.is_symlink())
                self.assertEqual(alias.read_bytes(), original.read_bytes())

        index = feed / "portable/stable/index.json"
        verify(index.with_suffix(".json.sig"), index)
        notice = json.loads(index.read_text())
        self.assertEqual(notice["schema"], "wobbegong-portable-pause-v1")
        self.assertEqual((notice["channel"], notice["through"]), ("stable", "0.1.6-1"))
        self.assertEqual(notice["expires_at"] - notice["issued_at"], 30 * 86400)
        # Six APT files, eight pacman files and the two portable notice files.
        self.assertEqual(sum(path.is_file() for path in output.rglob("*")), 16)


@unittest.skipUnless(shutil.which("bwrap"), "requires Bubblewrap network isolation")
class PortableChannels(unittest.TestCase):
    def test_signed_channels_remain_separate_and_rejected_updates_preserve_data(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        home, feed, keys = root / "home", root / "feed", root / "keys"
        for folder in (home, feed, keys):
            folder.mkdir(0o700)
        self.enterContext(patch.dict(os.environ, GNUPGHOME=str(keys)))
        self.addCleanup(subprocess.run, ["gpgconf", "--kill", "gpg-agent"], capture_output=True, timeout=5)
        stable, preview = signer("stable"), signer("preview")
        with patch.object(sys, "path", [str(HERE), *sys.path]):
            stage = runpy.run_path(str(HERE / "stage-release.py"))
        portable_index = stage["portable_index"]

        installer = (HERE / "install-release.sh").read_text()
        base = installer.split("feed='", 1)[1].split("'", 1)[0]
        publisher = installer.split("publisher='", 1)[1].split("'", 1)[0]
        (root / "installer").write_text(installer.replace(publisher, stable))
        (root / "curl").write_text(CURL)
        (root / "curl").chmod(0o755)
        command = [
            "bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--uid", "1000", "--gid", "1000", "--cap-drop", "ALL", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
            "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--dir", "/etc",
            "--bind", home, "/home/user", "--ro-bind", feed, "/feed",
            "--ro-bind", root / "curl", "/usr/bin/curl", "--ro-bind", root / "installer", "/install",
            "--setenv", "BASE", base, "--setenv", "HOME", "/home/user", "--setenv", "PATH", "/usr/bin",
            "--setenv", "WBG_DATA_DIR", "/home/user/Wobbegong-portable/data",
        ]
        for directory in ("/lib", "/lib64"):
            if Path(directory).is_dir():
                command.extend(["--ro-bind", directory, directory])

        def invoke(*args, expected=0):
            result = subprocess.run([*command, "--", "sh", "/install", *args],
                                    input="", capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
            return result

        def install(*args, reject=None):
            result = invoke(*args, expected=1 if reject else 0)
            if reject:
                self.assertIn(reject, result.stderr)
                if reject != "Portable updates paused":
                    self.assertNotIn("Portable updates paused", result.stdout + result.stderr)

        now = int(time.time())
        stable_dir, preview_dir = feed / "portable/stable", feed / "portable/preview"
        arch = feed / "arch/x86_64"
        first = signed_package(arch, "0.1.4-1", stable)
        trial = signed_package(preview_dir, "0.1.5-1", preview)
        # Serving a second key alongside the pinned key must not grant it authority.
        (feed / "wobbegong.gpg").write_bytes(gpg("--export", stable, preview))
        (preview_dir / "wobbegong.gpg").write_bytes(gpg("--export", preview))
        portable_index(stable_dir, first, "stable", stable, now)
        portable_index(preview_dir, trial, "preview", preview, now)
        main, beta = home / "Wobbegong-portable", home / "Wobbegong-preview"
        install("--portable", "stable")
        install("--portable-preview", preview)
        for profile in (main, beta):
            (profile / "data/sentinel").write_text(profile.name)

        def intact(installed="0.1.4-1"):
            self.assertEqual(os.readlink(main / "current"), "release-" + installed)
            self.assertEqual(os.readlink(beta / "current"), f"preview-{preview}-0.1.5-1")
            for profile in (main, beta):
                self.assertEqual((profile / "data/sentinel").read_text(), profile.name)
                self.assertEqual(list((profile / "data").iterdir()), [profile / "data/sentinel"])
                self.assertTrue((profile / "current/start").is_file())

        fetched = home / "package-fetch"

        def check(status, *messages, args=("--check-portable", "stable"), installed="0.1.4-1"):
            fetched.unlink(missing_ok=True)
            result = invoke(*args, expected=status)
            output = result.stderr if status in (1, 3) else result.stdout
            for message in messages:
                self.assertIn(message, output)
            self.assertFalse(fetched.exists(), "a check fetched the package or its signature")
            intact(installed)

        check(0, "matches the signed offer")
        check(0, "matches the signed offer", args=("--check-portable-preview", preview))
        check(1, "channel or publisher mismatch",
              args=("--check-portable-preview", preview, "/home/user/Wobbegong-portable"))
        install("--portable-preview", stable, reject="distinct publisher")
        install("--portable-preview", preview, "/home/user/Wobbegong-portable", reject="publisher mismatch")
        intact()
        update = signed_package(arch, "0.1.6-1", stable, broken=True)

        def issue(channel="stable", key=stable, issued=now, *, paused=False):
            for name in ("index.json", "index.json.sig"):
                (stable_dir / name).unlink()
            if paused:
                stage["portable_pause"](stable_dir, "0.1.6-1", channel, key, issued)
            else:
                portable_index(stable_dir, update, channel, key, issued)

        issue(key=preview)
        check(1, "publisher verification")
        install("--portable", "stable", reject="publisher verification")
        intact()
        issue(issued=now - 32 * 86400)
        check(1, "channel expired")
        install("--portable", "stable", reject="channel expired")
        intact()
        issue(channel="preview")
        install("--portable", "stable", reject="Invalid portable channel")
        intact()
        issue()
        check(2, "Newer signed offer", "0.1.6-1")
        install("--portable", "stable", "/home/user/Wobbegong-preview", reject="publisher mismatch")
        intact()
        # Valid signature and version, but different bytes from the signed index.
        signed_package(arch, "0.1.6-1", stable, "swapped")
        install("--portable", "stable", reject="does not match the signed portable channel")
        intact()
        # This authorized build passes --help but cannot start its local UI.
        signed_package(arch, "0.1.6-1", stable, broken=True)
        install("--portable", "stable", reject="startup check failed")
        intact()
        self.assertFalse((main / "release-0.1.6-1").exists())
        active = {path: path.read_bytes() for path in stable_dir.glob("index.json*")}
        fetched.unlink()
        issue(paused=True, key=preview)
        install("--portable", "stable", reject="publisher verification")
        issue(paused=True, issued=now - 32 * 86400)
        install("--portable", "stable", reject="channel expired")
        self.assertFalse(fetched.exists())
        issue(paused=True)
        affected = ("Portable updates paused through 0.1.6-1", "installed version is affected")
        check(3, *affected)
        # Exact installs never consult the channel. The check alone must have saved the pause.
        install("--portable", "0.1.6-1", reject="Portable updates paused")
        install("--portable", "stable", reject="Portable updates paused")
        self.assertFalse(fetched.exists())
        intact()
        # Replaying the original signed index cannot resume the withdrawn revision.
        for path, data in active.items():
            path.write_bytes(data)
        check(3, *affected)
        install("--portable", "stable", reject="Portable updates paused")
        self.assertFalse(fetched.exists(), "a pause must stop before fetching the package or signature")
        install("--portable-offline", "0.1.6-1", "/feed/arch/x86_64", reject="Portable updates paused")
        self.assertFalse(fetched.exists())
        # The preview package is older, but authenticated by another publisher.
        install("--portable-preview", preview, reject="Already installed")
        intact()
        update = signed_package(arch, "0.1.6-2", stable)
        issue()
        check(3, *affected, "Newer signed offer", "0.1.6-2")
        install("--portable", "stable")
        check(0, "matches the signed offer", installed="0.1.6-2")


if __name__ == "__main__":
    unittest.main()
