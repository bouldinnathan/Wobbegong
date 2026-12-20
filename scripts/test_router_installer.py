#!/usr/bin/env python3
"""Exercise the release installer in a disposable filesystem with no network."""

import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


INSTALLER = Path(__file__).resolve().parents[1] / "packaging/wobbegong-secure-linux/install-release.sh"
ADDRESSES = """\
2: eth0    inet 10.1.0.2/24 brd 10.1.0.255 scope global eth0
3: wlan0    inet6 fd00::22/64 scope global dynamic
3: wlan0    inet 192.168.1.50/24 brd 192.168.1.255 scope global dynamic wlan0
"""
STUB = r"""#!/bin/sh
echo "${0##*/} $*" >> "$HOME/calls"
if [ -f "$HOME/migration" ]; then
    failure=$(cat "$HOME/migration")
    case "${0##*/} $*" in
        'curl '*) for target do :; done; echo public-key > "$target"; exit 0 ;;
        'gpg '*)
            if [ "$failure" = key ]; then echo pub:; echo fpr:::::::::WRONG:; exit 0; fi ;;
        'sudo mktemp '*|'sudo cp '*|'sudo rm '*|'sudo install '*|'sudo tee '*) exec "$@" ;;
        'sudo apt-get -o '*|'sudo pacman -Syu '*)
            case "$failure" in
                refresh) exit 1 ;;
                cancel) kill -TERM "$PPID"; exit 1 ;;
            esac
            if [ "$1" = pacman ] && [ "$failure" = signature ]; then exit 1; fi ;;
        'sudo apt-get install -y wobbegong') [ "$failure" != signature ]; exit $? ;;
        'wbg --service-vault vault list --selected') echo '{"vault_status": "found"}'; exit 0 ;;
        'wbg --service-vault ui url') echo http://127.0.0.1:28421/; exit 0 ;;
    esac
fi
case "${0##*/} $*" in
    'ip -o addr show up scope global') cat "$HOME/addresses" ;;
    'ip -4 route show default') echo 'default via 192.168.1.1 dev wlan0 proto dhcp metric 600' ;;
    'gpg '*) awk -F"'" '/^publisher=/ {print "pub:"; print "fpr:::::::::" $2 ":"}' /installer ;;
    'sudo tee '*) cat >/dev/null ;;
    'wbg relay trust '*) exit 1 ;;
    'wbg '*' status') echo '  "relay_addr": "10.1.0.3:19410",' ;;
    'wbg '*' relay fingerprint'|'wbgd '*|'systemctl '*|'sudo '*|'curl '*) ;;
    *) exit 2 ;;
esac
"""


@unittest.skipUnless(shutil.which("bwrap"), "Router installer tests require Bubblewrap")
class RouterInstallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if platform.machine() != "x86_64":
            raise unittest.SkipTest("The Linux release installer requires x86-64")
        cls.base = [
            "bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--uid", "1000", "--gid", "1000", "--cap-drop", "ALL", "--clearenv",
            "--setenv", "HOME", "/home/tester", "--setenv", "PATH", "/usr/bin",
            "--tmpfs", "/tmp", "--dev", "/dev", "--symlink", "usr/bin", "/bin",
        ]
        for directory in ("/lib", "/lib64", "/usr/lib", "/usr/lib64"):
            if Path(directory).is_dir():
                cls.base.extend(["--ro-bind", directory, directory])
        for name in "sh id uname awk grep cat mkdir mktemp rm cmp cp install tee".split():
            binary = shutil.which(name)
            if not binary:
                raise unittest.SkipTest(f"Missing installer prerequisite: {name}")
            cls.base.extend(["--ro-bind", Path(binary).resolve(), f"/usr/bin/{name}"])
        # Some runners have Bubblewrap installed but disable user namespaces.
        probe = subprocess.run([*cls.base, "--", "/bin/sh", "-c", ":"],
                               text=True, capture_output=True, timeout=5)
        if probe.returncode:
            raise unittest.SkipTest(f"Cannot start isolated shell: {probe.stderr.strip()}")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.config = self.home / ".config/wobbegong/router.env"
        self.addresses = self.home / "addresses"
        self.addresses.write_text(ADDRESSES)
        (self.home / "passwd").write_text("tester:x:1000:1000::/home/tester:/bin/sh\n")
        stub = self.home / "stub"
        stub.write_text(STUB)
        stub.chmod(0o755)

    def sandbox(self, *args, answers="", expected=0):
        # Writable mounts are all inside the disposable test directory.
        command = [
            *self.base, "--bind", self.home, "/home/tester", "--chdir", "/home/tester",
            "--bind", self.home / "etc", "/etc", "--tmpfs", "/var/tmp",
            "--ro-bind", self.home / "os-release", "/etc/os-release",
            "--ro-bind", self.home / "passwd", "/etc/passwd", "--ro-bind", INSTALLER, "/installer",
        ]
        (self.home / "etc").mkdir(exist_ok=True)
        for name in "ip sudo systemctl curl gpg wbg wbgd".split():
            command.extend(["--ro-bind", self.home / "stub", f"/usr/bin/{name}"])
        command.extend(["--", "/bin/sh", *args])
        result = subprocess.run(command, input=answers, text=True, capture_output=True, timeout=5)
        self.output = result.stdout + result.stderr
        self.assertEqual(result.returncode, expected, self.output)

    def install(self, answers, *, arch=False, manual=True, expected=0):
        release = self.home / "os-release"
        release.write_text("ID=arch\n" if arch else "ID=debian\nVERSION_ID=13\n")
        options = ["--manual-updates"] if manual else []
        self.sandbox("/installer", "--router", *options, answers=answers, expected=expected)
        return (self.home / "calls").read_text()

    def test_enter_selects_default_route_interface_and_starts_independently(self):
        calls = self.install("\n\n")
        self.assertCountEqual(
            self.config.read_text().splitlines(),
            ["WBG_ROUTER_LISTEN=192.168.1.50:19410", "WBG_ROUTER_BOOTSTRAP=none",
             "WBG_ROUTER_INTERFACE=wlan0"],
        )
        self.assertNotIn("wbg relay trust", calls)
        self.assertIn("--check-router-config", calls)
        self.assertIn("systemctl --user enable --now wobbegong-router.service", calls)
        self.assertIn("Running independently", self.output)
        self.addresses.write_text(ADDRESSES.replace("192.168.1.50", "192.168.1.80"))
        self.sandbox("-c", "set -a; . .config/wobbegong/router.env; "
                     "RUNTIME_DIRECTORY=$HOME sh .config/wobbegong/router-address")
        self.assertEqual((self.home / "listen.env").read_text(), "WBG_ROUTER_LISTEN=192.168.1.80:19410\n")

    def test_public_only_network_waits_without_claiming_to_be_listening(self):
        self.addresses.write_text("2: eth0    inet 203.0.113.17/24 scope global eth0\n")
        calls = self.install("\n\n")
        self.assertIn("WBG_ROUTER_LISTEN=\n", self.config.read_text())
        self.assertIn("--no-block wobbegong-router.service", calls)
        self.assertNotIn("Router listening", self.output)

    def test_retry_wildcard_and_unassigned_address_then_choose_another_interface(self):
        self.install("0.0.0.0\n192.168.1.1\n10.1.0.2:20000\n\n")
        self.assertIn("WBG_ROUTER_LISTEN=10.1.0.2:20000\n", self.config.read_text())

    def test_unreachable_upstream_can_retry_then_choose_independent(self):
        calls = self.install("\n192.168.1.60\nr\ni\n")
        self.assertEqual(calls.count("wbg relay trust 192.168.1.60"), 2)
        self.assertIn("WBG_ROUTER_BOOTSTRAP=none\n", self.config.read_text())

    def test_rerun_preserves_saved_settings_and_blank_keeps_update_preference(self):
        saved = (
            "WBG_ROUTER_LISTEN=10.1.0.2:20000\n"
            "WBG_ROUTER_BOOTSTRAP=10.1.0.3:19410#AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\n"
        )
        self.config.parent.mkdir(parents=True)
        self.config.write_text(saved)
        calls = self.install("\n", manual=False)
        self.assertEqual(self.config.read_text(), saved)
        self.assertNotIn("wbg relay trust", calls)
        self.assertNotIn("unattended-upgrades", calls)
        self.assertNotIn("52wobbegong-updates", calls)

    def test_enter_does_not_consent_to_arch_upgrade(self):
        calls = self.install("\n\n\n", arch=True, expected=1)
        self.assertIn("System upgrade cancelled", self.output)
        self.assertNotIn("sudo ", calls)
        self.assertFalse(self.config.exists())

    def test_feed_migration_is_reversible_until_the_package_installs(self):
        root = self.home / "etc"
        old = "https://raw.githubusercontent.com/bouldinnathan/wobbegong-releases/refs/heads/packages"
        saved = {
            self.config: "WBG_ROUTER_LISTEN=10.1.0.2:20000\nWBG_ROUTER_BOOTSTRAP=none\n",
            self.home / ".local/state/wobbegong-router/node.key": "router identity",
            self.config.with_name("headless-vault.path"): "/home/tester/vault",
            self.home / "vault/vault.db": "existing account",
            root / "apt/apt.conf.d/52wobbegong-updates": "saved preference",
            root / "apt/sources.list.d/other.sources": "unrelated repository",
            root / "pacman.conf": "[options]\nInclude = /etc/pacman.d/other.conf\n",
            root / "pacman.d/other.conf": "[other]\n",
        }
        for path, content in saved.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        key = root / "apt/keyrings/wobbegong.gpg"
        key.parent.mkdir(parents=True)
        key.write_text("original key")
        for arch in (False, True):
            source = root / ("pacman.d/wobbegong.conf" if arch else "apt/sources.list.d/wobbegong.sources")
            contents = (f"[wobbegong]\nSigLevel = Required DatabaseRequired TrustedOnly\nServer = {old}/arch/$arch\n"
                        if arch else f"Types: deb\nURIs: {old}/apt\nSuites: stable\nComponents: main\n"
                        "Architectures: amd64\nSigned-By: /etc/apt/keyrings/wobbegong.gpg\n")
            source.write_text(contents)
            (self.home / "os-release").write_text("ID=arch\n" if arch else "ID=debian\nVERSION_ID=13\n")
            role = "--router" if arch else "--headless"
            for fault in ("key", "refresh", "signature", "cancel", "mixed", "success"):
                with self.subTest(arch=arch, fault=fault):
                    (self.home / "migration").write_text(fault)
                    (self.home / "calls").write_text("")
                    original = contents + ("extra repository\n" if fault == "mixed" else "")
                    source.write_text(original)
                    before = key.read_text()
                    ok = fault == "success"
                    self.sandbox("/installer", role, answers="y\n\n" if arch else "\n",
                                 expected=0 if ok else 1)
                    calls = (self.home / "calls").read_text()
                    self.assertEqual(source.read_text(), original.replace("wobbegong-releases", "Wobbegong")
                                     if ok else original)
                    self.assertEqual(key.read_text(), "public-key\n" if ok and not arch else before)
                    for path, content in saved.items():
                        extra = "\nInclude = /etc/pacman.d/wobbegong.conf\n" if (
                            ok and arch and path == root / "pacman.conf") else ""
                        self.assertEqual(path.read_text(), content + extra)
                    if ok:
                        self.assertIn(f"enable --now wobbegong-{role[2:]}.service", calls)
                        if not arch:
                            self.assertIn("wbg --service-vault ui url", calls)
                    else:
                        self.assertNotIn("enable --now", calls)
                    self.assertNotIn("pacman-key --add", calls)
                    if fault in ("key", "mixed"):
                        self.assertNotIn("sudo pacman-key", calls)
                        self.assertNotIn("sudo apt-get", calls)


if __name__ == "__main__":
    unittest.main()
