"""Exercise removal inside temporary Bubblewrap roots, with no host services or packages."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
INSTALLER = (HERE / "install-release.sh").read_text()
FEED = INSTALLER.split("feed='", 1)[1].split("'", 1)[0]
STUB = """#!/bin/sh
name=${0##*/}
case "$name $*" in
    'stat -c %u:%a /etc/wobbegong') exec /usr/bin/real-stat -c '0:%a' "$3" ;;
    'stat -c %u:%a:%h /etc/wobbegong/update-mode') exec /usr/bin/real-stat -c '0:%a:%h' "$3" ;;
    'dpkg-query '*) echo installed ;;
    'pacman -Qq wobbegong') echo wobbegong ;;
    'systemctl --user show '*)
        for unit do :; done
        echo "/usr/lib/systemd/user/$unit" ;;
    'systemctl is-active '*) exit 3 ;;
    'sudo /usr/bin/true') echo validated >> /home/user/calls ;;
    'sudo '*) exec "$@" ;;
    'dpkg '*|'pacman '*)
        echo "$name $*" >> /home/user/calls
        [ ! -e /home/user/reject-package ] ;;
    'systemctl '*) echo "$name $*" >> /home/user/calls ;;
    *) exit 77 ;;
esac
"""


@unittest.skipUnless(shutil.which("bwrap"), "requires an isolated filesystem")
class UninstallTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.etc = self.root / "etc"
        self.home = self.root / "home"
        self.etc.mkdir()
        self.home.mkdir()
        (self.home / "calls").touch()
        (self.home / "vault.db").write_bytes(b"original")
        (self.home / "router.env").write_bytes(b"original")
        stub = self.root / "stub"
        stub.write_text(STUB)
        stub.chmod(0o755)
        self.command = [
            "bwrap", "--unshare-all", "--new-session", "--die-with-parent",
            "--uid", "1000", "--gid", "1000", "--cap-drop", "ALL", "--clearenv",
            "--dev", "/dev", "--tmpfs", "/tmp", "--symlink", "usr/bin", "/bin",
            "--bind", self.home, "/home/user", "--bind", self.etc, "/etc",
            "--setenv", "HOME", "/home/user", "--setenv", "PATH", "/usr/bin",
            "--ro-bind", HERE / "uninstall-release.sh", "/uninstall",
        ]
        for directory in ("/lib", "/lib64", "/usr/lib", "/usr/lib64"):
            if Path(directory).is_dir():
                self.command.extend(["--ro-bind", directory, directory])
        for name in "sh id cat cmp awk grep sed rm".split():
            self.command.extend(["--ro-bind", Path(shutil.which(name)).resolve(), f"/usr/bin/{name}"])
        self.command.extend(["--ro-bind", Path(shutil.which("stat")).resolve(), "/usr/bin/real-stat"])
        for name in "sudo dpkg-query dpkg pacman systemctl stat".split():
            self.command.extend(["--ro-bind", stub, f"/usr/bin/{name}"])
        probe = subprocess.run([*self.command, "--", "sh", "-c", ":"],
                               text=True, capture_output=True, timeout=5)
        if probe.returncode:
            self.skipTest(f"Cannot start an isolated process: {probe.stderr.strip()}")

    def write(self, relative, data):
        path = self.etc / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def update_units(self, manager, scope):
        # Exercise the installer's actual templates without running setup.
        files = []
        for suffix in ("timer", "service"):
            function = f"write_{scope}_{suffix}"
            start = INSTALLER.index(f"\n{function}() {{\n") + 1
            end = INSTALLER.index("\n}\n", start) + 2
            script = f"manager=$1\n{INSTALLER[start:end]}\n{function}\n"
            contents = subprocess.run(
                [*self.command, "--", "sh", "-eu", "-c", script, "sh", manager],
                check=True, text=True, capture_output=True, timeout=5,
            ).stdout
            self.assertIn("[Unit]", contents)
            files.append(self.write(f"systemd/system/wobbegong-{scope}-updates.{suffix}", contents))
        return files

    def run_tool(self, *options, answer="remove", expected=0):
        result = subprocess.run([*self.command, "--", "sh", "/uninstall", *options],
                                input=answer + "\n", text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        for name in ("vault.db", "router.env"):
            self.assertEqual((self.home / name).read_bytes(), b"original")
        return (self.home / "calls").read_text()

    def apt(self):
        self.write("os-release", "ID=debian\n")
        self.feed = self.write("apt/sources.list.d/wobbegong.sources",
                               f"Types: deb\nURIs: {FEED}/apt\nSuites: stable\nComponents: main\n"
                               "Architectures: amd64\nSigned-By: /etc/apt/keyrings/wobbegong.gpg\n")
        self.settings = self.write("apt/apt.conf.d/52wobbegong-updates",
                                   'Unattended-Upgrade::Origins-Pattern { "o=Wobbegong,l=Wobbegong,a=stable"; };\n'
                                   'APT::Periodic::Unattended-Upgrade "1";\n')

    def test_apt_removes_only_project_entries_and_keeps_shared_timers(self):
        self.apt()
        limited = self.update_units("apt", "only")
        marker = self.write("wobbegong/update-mode", "automatic\n")
        marker.chmod(0o644)
        marker.parent.chmod(0o755)
        other = self.write("apt/sources.list.d/other.sources", "keep\n")
        calls = self.run_tool()
        self.assertIn("dpkg --remove wobbegong", calls)
        self.assertIn("systemctl disable --now wobbegong-only-updates.timer", calls)
        self.assertFalse(any(path.exists() for path in limited))
        self.assertFalse(marker.exists())
        self.assertNotIn("apt-daily", calls)
        for role in ("router", "headless"):
            self.assertIn(f"systemctl --user disable --now wobbegong-{role}.service", calls)
        self.assertFalse(self.feed.exists())
        self.assertFalse(self.settings.exists())
        self.assertEqual(other.read_text(), "keep\n")

    def test_uninstall_accepts_both_legacy_daily_timers(self):
        self.apt()
        for persistent in ("", "Persistent=true\n"):
            timer, _ = self.update_units("apt", "only")
            timer.write_text("[Unit]\nDescription=Update only Wobbegong at 04:00 local time\n\n"
                             "[Timer]\nOnCalendar=*-*-* 04:00:00\nRandomizedDelaySec=30m\n"
                             f"{persistent}\n[Install]\nWantedBy=timers.target\n")
            self.run_tool()
            self.assertFalse(timer.exists())

    def test_custom_mode_or_unsafe_directory_blocks_removal(self):
        self.apt()
        marker = self.write("wobbegong/update-mode", "ask\nextra\n")
        marker.chmod(0o644)
        marker.parent.chmod(0o755)
        self.assertEqual(self.run_tool(expected=1), "")
        marker.write_text("manual\n")
        marker.parent.chmod(0o777)
        self.assertEqual(self.run_tool(expected=1), "")
        self.assertTrue(marker.exists())

    def test_arch_preserves_other_repositories_and_timers(self):
        self.write("os-release", "ID=manjaro\n")
        other = "[options]\nInclude = /etc/pacman.d/keep.conf\n"
        config = self.write("pacman.conf", other + "Include = /etc/pacman.d/wobbegong.conf\n")
        feed = self.write("pacman.d/wobbegong.conf", "[wobbegong]\nSigLevel = Required DatabaseRequired TrustedOnly\n"
                          f"Server = {FEED}/arch/$arch\n")
        files = [feed, *self.update_units("pacman", "arch"), *self.update_units("pacman", "only")]
        unrelated = self.write("systemd/system/keep.timer", "keep\n")
        calls = self.run_tool()
        self.assertIn("pacman -R --noconfirm wobbegong", calls)
        self.assertIn("systemctl disable --now wobbegong-arch-updates.timer", calls)
        self.assertIn("systemctl disable --now wobbegong-only-updates.timer", calls)
        self.assertEqual(config.read_text(), other)
        self.assertEqual(unrelated.read_text(), "keep\n")
        self.assertFalse(any(path.exists() for path in files))

    def test_preview_cancel_and_failed_removal_keep_the_feed(self):
        self.apt()
        self.assertEqual(self.run_tool("--check"), "")
        self.assertEqual(self.run_tool(answer="", expected=1), "")
        (self.home / "reject-package").touch()
        self.assertIn("dpkg --remove", self.run_tool(expected=1))
        self.assertTrue(self.feed.exists())
        self.assertTrue(self.settings.exists())

    def test_refuse_custom_and_linked_files_before_stopping_services(self):
        self.apt()
        for unit in self.update_units("apt", "only"):
            with self.subTest(unit=unit.name):
                original = unit.read_text()
                custom = original + "# Local customization\n"
                unit.write_text(custom)
                self.assertEqual(self.run_tool(expected=1), "")
                self.assertEqual(unit.read_text(), custom)
                unit.write_text(original)
        self.feed.write_text(self.feed.read_text() + "\nTypes: deb\nURIs: https://other.invalid\n")
        self.assertEqual(self.run_tool(expected=1), "")
        self.feed.unlink()
        self.feed.symlink_to("/home/user/vault.db")
        self.assertEqual(self.run_tool(expected=1), "")


if __name__ == "__main__":
    unittest.main()
