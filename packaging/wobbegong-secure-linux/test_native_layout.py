"""Check the launchers and help installed by both Linux package profiles."""

from configparser import ConfigParser
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import native_layout
from native_layout import PACKAGE_DIR, PRIVATE, PUBLIC, installed_files, package_hooks


ROUTER_SETTINGS = "org.wobbegong.WobbegongRouterSettings.desktop"


def layout(profile, family):
    payload = {f"bin/{name}": name.encode() for name in ("wobbegong", "wbgd", "wbg")}
    return installed_files(payload, b"{}", b"license", b"notices", profile=profile, family=family)


def desktop(files, name):
    entry = ConfigParser(interpolation=None)
    entry.read_string(files[f"usr/share/applications/{name}"][0].decode())
    return entry


def headless(files):
    unit = files["usr/lib/systemd/user/wobbegong-headless.service"][0].decode()
    settings = dict(shlex.split(line[12:])[0].split("=", 1)
                    for line in unit.splitlines() if line.startswith("Environment="))
    return unit, settings


class NativeLayoutTests(unittest.TestCase):
    def test_only_public_install_upgrade_and_removal_run_the_update_policy(self):
        # Never run the real policy on the build host.
        fixture = """exit 99
# BEGIN PACKAGE UPDATE POLICY
package_update_policy() {
    echo "$manager $1 $PATH"
    false
    echo "continued after failure"
}
# END PACKAGE UPDATE POLICY
exit 99
"""
        with tempfile.TemporaryDirectory() as directory, patch.object(native_layout, "PACKAGE_DIR", Path(directory)):
            source = Path(directory) / "install-release.sh"
            for family in ("debian", "arch"):
                self.assertEqual(package_hooks(PRIVATE, family), {})
            source.write_text(fixture + fixture)
            with self.assertRaises(ValueError):
                package_hooks(PUBLIC, "arch")
            source.write_text(fixture)
            deb = package_hooks(PUBLIC, "debian")
            arch = package_hooks(PUBLIC, "arch")["wobbegong.install"].decode()
        cases = [
            (deb["postinst"].decode(), "configure", "apt install"),
            (deb["prerm"].decode(), "remove", "apt remove"),
            (deb["prerm"].decode(), "upgrade", ""),
            (deb["postinst"].decode(), "abort-upgrade", ""),
            (arch + 'post_install "$1"', "1", "pacman install"),
            (arch + 'post_upgrade "$1"', "2", "pacman install"),
            (arch + 'pre_remove "$1"', "2", "pacman remove"),
        ]
        for script, arg, expected in cases:
            result = subprocess.run(["/bin/sh", "-ec", script, "hook", arg], check=True,
                                    text=True, capture_output=True, timeout=2)
            self.assertEqual(result.stdout, expected + " /usr/sbin:/usr/bin:/sbin:/bin\n" if expected else "")
            self.assertEqual("Warning:" in result.stderr, bool(expected))

    def test_public_does_not_depend_on_private_templates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for filename in ("native-headless.service.in", "public.desktop.in", "public-router-settings.desktop.in",
                             "public-router.service.in", "uninstall-release.sh", "PUBLIC_INSTALL.md"):
                (root / filename).write_bytes((PACKAGE_DIR / filename).read_bytes())
            with patch.object(native_layout, "PACKAGE_DIR", root):
                debian, arch = layout(PUBLIC, "debian"), layout(PUBLIC, "arch")
        self.assertEqual(debian.pop("usr/share/doc/wobbegong/copyright"),
                         arch.pop("usr/share/licenses/wobbegong/LICENSE"))
        self.assertEqual(debian, arch)
        # Local router controls open in their own terminal. No browser, URL
        # arguments or extra desktop actions can invoke them indirectly.
        settings = desktop(debian, ROUTER_SETTINGS)
        self.assertEqual(settings.sections(), ["Desktop Entry"])
        launcher = settings["Desktop Entry"]
        self.assertEqual(launcher["Type"], "Application")
        self.assertEqual(launcher["Name"], "Wobbegong Router Settings")
        self.assertEqual(launcher["TryExec"], "/usr/bin/wbg")
        self.assertEqual(launcher["Exec"], "/usr/bin/wbg router settings")
        self.assertTrue(launcher.getboolean("Terminal"))
        self.assertEqual(launcher["Categories"], "Network;Settings;")
        self.assertEqual(debian[f"usr/share/applications/{ROUTER_SETTINGS}"][1], 0o644)
        guide = debian["usr/share/doc/wobbegong/INSTALL.md"][0]
        self.assertEqual(guide, (PACKAGE_DIR / "PUBLIC_INSTALL.md").read_bytes())
        self.assertEqual(debian["usr/bin/wobbegong-uninstall"],
                         ((PACKAGE_DIR / "uninstall-release.sh").read_bytes(), 0o755))
        self.assertNotIn(b"wobbegong-secure-private", guide)
        for setting in (b"--allow-pinned-remote-relays", b"--choose-vault", b"--offline",
                        b"--no-open", b"28421", b"headless-vault.path", b"--managed-router",
                        b"router.env", b"64 MiB", b"24 hours", b"wbg router limits"):
            self.assertIn(setting, guide)
        self.assertEqual(debian["usr/share/doc/wobbegong/THIRD_PARTY_NOTICES.txt"], (b"notices", 0o644))
        for program in ("wobbegong", "wbgd", "wbg"):
            self.assertEqual(debian[f"usr/bin/{program}"], (program.encode(), 0o755))

    def test_public_launcher_and_installer_agree(self):
        files = layout(PUBLIC, "debian")
        entry = desktop(files, "org.wobbegong.Wobbegong.desktop")
        command = "/usr/bin/wbg desktop"
        self.assertEqual(entry["Desktop Entry"]["Name"], "Wobbegong")
        self.assertEqual(entry["Desktop Entry"]["TryExec"], "/usr/bin/wbg")
        self.assertEqual(entry["Desktop Entry"]["Exec"], command)
        self.assertIn(f"'Exec={command}'", (PACKAGE_DIR / "install-release.sh").read_text())
        self.assertEqual(entry["Desktop Entry"]["Actions"], "ChooseVault;Offline;")
        self.assertEqual(entry["Desktop Action ChooseVault"]["Exec"], command + " --choose-vault")
        self.assertEqual(entry["Desktop Action Offline"]["Exec"], command + " --offline")
        unit, settings = headless(files)
        self.assertEqual(settings, {
            "WBG_HEADLESS_PROGRAM": "/usr/bin/wobbegong",
            "WBG_HEADLESS_UI_PORT": "28421",
            "WBG_HEADLESS_OFFLINE_FLAG": "--allow-pinned-remote-relays",
            "WBG_AUTOMATIC_RESTART": "headless",
        })
        self.assertIn("EnvironmentFile=-%E/wobbegong/headless.env", unit)
        self.assertIn('$WBG_HEADLESS_OFFLINE_FLAG --no-open --ui-port ${WBG_HEADLESS_UI_PORT} '
                      '--service-vault-file "%E/wobbegong/headless-vault.path"', unit)
        router = files["usr/lib/systemd/user/wobbegong-router.service"][0].decode()
        self.assertIn("EnvironmentFile=%E/wobbegong/router.env", router)
        self.assertIn("Environment=WBG_AUTOMATIC_RESTART=router", router.splitlines())
        for service in (unit, router):
            settings = ConfigParser(interpolation=None, strict=False)
            settings.read_string(service)
            self.assertEqual(settings["Service"]["ExecCondition"], "/usr/bin/wbg updates check-activation")
            self.assertEqual(settings["Service"]["SuccessExitStatus"], "75")
            self.assertEqual(settings["Service"]["RestartForceExitStatus"], "75")
            self.assertEqual(service.count("ExecCondition="), 1)
        # Preflight and both launchers must read the same saved router limits.
        local = (PACKAGE_DIR / "wobbegong-router.service").read_text()
        self.assertNotIn("ExecCondition=", local)
        self.assertNotIn("WBG_AUTOMATIC_RESTART", local)
        self.assertNotIn("WBG_AUTOMATIC_RESTART", (PACKAGE_DIR / "wobbegong-headless.service").read_text())
        self.assertNotIn("ExecCondition=", (PACKAGE_DIR / "wobbegong-headless.service").read_text())
        for unit, binary in ((router, "/usr/bin/wbgd"), (local, "%h/.local/wobbegong-router/bin/wbgd")):
            self.assertIn(f"ExecStart={binary} --managed-router --relay --allow-pinned-remote-relays "
                          "--data-dir %S/wobbegong-router --listen-addr ${WBG_ROUTER_LISTEN} "
                          "--bootstrap-relay ${WBG_ROUTER_BOOTSTRAP}", unit.splitlines())
        for name in ("install-release.sh", "install-router.sh"):
            installer = (PACKAGE_DIR / name).read_text().replace("\\\n", " ")
            preflight, = (line for line in installer.splitlines() if "--check-router-config" in line)
            self.assertIn("--managed-router", preflight)
            self.assertNotIn("--media-quota-mib", preflight)
            self.assertNotIn("--relay-retention-hours", preflight)

    def test_private_packages_stay_offline_with_family_help(self):
        for family, doc in (("debian", "DEBIAN.md"), ("arch", "ARCH.md")):
            with self.subTest(family=family):
                files = layout(PRIVATE, family)
                entry = desktop(files, "org.wobbegong.WobbegongSecureTest.desktop")
                self.assertEqual(entry["Desktop Entry"]["Exec"], "/usr/bin/wobbegong --offline")
                self.assertEqual(entry["Desktop Action ChooseVault"]["Exec"],
                                 "/usr/bin/wobbegong --offline --choose-vault")
                self.assertNotIn("usr/lib/systemd/user/wobbegong-router.service", files)
                self.assertNotIn(f"usr/share/applications/{ROUTER_SETTINGS}", files)
                self.assertNotIn("usr/bin/wobbegong-uninstall", files)
                unit, settings = headless(files)
                self.assertNotIn("ExecCondition=", unit)
                self.assertNotIn("WBG_AUTOMATIC_RESTART", unit)
                self.assertNotIn("RestartForceExitStatus=", unit)
                self.assertNotIn("@ACTIVATION_CHECK@", unit)
                self.assertEqual(settings["WBG_HEADLESS_OFFLINE_FLAG"], "--offline")
                self.assertEqual(files["usr/share/doc/wobbegong-secure-private/INSTALL.md"][0],
                                 (PACKAGE_DIR / doc).read_bytes())

    def test_unknown_profile_never_enables_networking(self):
        with self.assertRaises(ValueError):
            layout("wobbegong", "arch")
        with self.assertRaises(ValueError):
            layout(PUBLIC, "other")


if __name__ == "__main__":
    unittest.main()
