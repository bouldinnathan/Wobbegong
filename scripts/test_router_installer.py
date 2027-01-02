#!/usr/bin/env python3
"""Exercise the release installer in a disposable filesystem with no network."""

import platform
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


INSTALLER = Path(__file__).resolve().parents[1] / "packaging/wobbegong-secure-linux/install-release.sh"
APT_ORIGIN = 'Unattended-Upgrade::Origins-Pattern { "o=Wobbegong,l=Wobbegong,a=stable"; };\n'
ARCH_TIMER = """\
[Unit]
Description=Apply pacman system updates at 04:00 local time

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=30m

[Install]
WantedBy=timers.target
"""
DAILY_TIMER = ARCH_TIMER.replace("Apply pacman system updates", "Update only Wobbegong")
ADDRESSES = """\
2: eth0    inet 10.1.0.2/24 brd 10.1.0.255 scope global eth0
3: wlan0    inet6 fd00::22/64 scope global dynamic
3: wlan0    inet 192.168.1.50/24 brd 192.168.1.255 scope global dynamic wlan0
"""
STUB = r"""#!/bin/sh
# Strip the package-hook coordination variable before matching commands.
if [ "${0##*/}" = sudo ]; then
    if [ "${1:-}" = WBG_INSTALLER_SCHEDULE=1 ]; then
        shift
    elif [ "${2:-}" = WBG_INSTALLER_SCHEDULE=1 ]; then
        shift 2
        set -- -n "$@"
    fi
fi
echo "${0##*/} $*" >> "$HOME/calls"
# Record the original invocation before emulating noninteractive sudo.
if [ "${0##*/}" = sudo ] && [ "${1:-}" = -n ]; then
    shift
    # Ubuntu 26.04 sudo-rs may deny ticket validation on a passwordless login.
    if [ "${1:-}" = -v ]; then exit 1; fi
    if [ "${1:-}" = DEBIAN_FRONTEND=noninteractive ]; then shift; fi
fi
if [ -f "$HOME/migration" ]; then
    failure=$(cat "$HOME/migration")
    case "${0##*/} $*" in
        'dpkg-query -W -f=${db:Status-Status} ${db:Status-Eflag} ${Version} wobbegong')
            if [ "$failure" = fresh ] && ! grep -q '^sudo apt-get install ' "$HOME/calls"; then exit 1; fi
            if grep -q '^sudo apt-get install ' "$HOME/calls"; then
                case "$failure" in
                    missing-record) exit 1 ;;
                    wrong-version) echo 'installed ok 0.1.4-1'; exit 0 ;;
                    incomplete) echo 'installed reinstreq 0.1.3-1'; exit 0 ;;
                    interrupted) echo 'half-installed reinstreq 0.1.3-1'; exit 0 ;;
                esac
            fi
            case "$failure" in
                missing) echo 'config-files ok 0.1.3-1' ;;
                unpacked|half-configured) echo "$failure ok 0.1.3-1" ;;
                reinstreq) echo 'installed reinstreq 0.1.3-1' ;;
                *) echo 'installed ok 0.1.3-1' ;;
            esac
            exit 0 ;;
        'pacman -Q wobbegong')
            case "$failure" in missing|database) exit 1 ;; esac
            if grep -Eq '^sudo .*pacman (-Syu |--config )' "$HOME/calls"; then
                case "$failure" in
                    missing-record) exit 1 ;;
                    downgrade) echo 'wobbegong 0.1.2-1'; exit 0 ;;
                    success) echo 'wobbegong 0.1.4-1'; exit 0 ;;
                esac
            fi
            echo 'wobbegong 0.1.3-1'; exit 0 ;;
        'vercmp 0.1.2-1 0.1.3-1') echo -1; exit 0 ;;
        'vercmp 0.1.3-1 0.1.3-1') echo 0; exit 0 ;;
        'vercmp 0.1.4-1 0.1.3-1'|'vercmp 0.1.3-1 0.1.2-1'|'vercmp 0.1.4-1 0.1.2-1') echo 1; exit 0 ;;
        'curl '*) for target do :; done; echo public-key > "$target"; exit 0 ;;
        'gpg '*)
            if [ "$failure" = key ]; then echo pub:; echo fpr:::::::::WRONG:; exit 0; fi ;;
        'sudo mktemp '*|'sudo cp '*|'sudo rm '*|'sudo install '*|'sudo tee '*) exec "$@" ;;
        'sudo pacman-key --list-keys '*) [ "$failure" != new-key-failure ]; exit $? ;;
        'sudo apt-get install '*|'sudo pacman --config '*)
            if [ "$failure" = dependencies ]; then exit 1; fi
            if [ "$1" = apt-get ] && { [ "$failure" = signature ] || [ "$failure" = interrupted ]; }; then exit 1; fi ;;
        'sudo apt-get -o '*|'sudo pacman -Syu '*)
            case "$failure" in
                refresh) exit 1 ;;
                cancel) kill -TERM "$PPID"; exit 1 ;;
                signature|new-key-failure) if [ "$1" = pacman ]; then exit 1; fi ;;
            esac ;;
        'wbg --service-vault vault list --selected')
            printf '%s\n' '[{' '  "data_dir": "/home/tester/vault",' '  "vault_status": "found"' '}]'
            exit 0 ;;
        'wbg --service-vault ui url') echo http://127.0.0.1:28421/; exit 0 ;;
    esac
fi
case "${0##*/} $*" in
    'apt-get -s '*'yt-dlp '*)
        if [ -f "$HOME/no-video" ]; then exit 1; fi
        case "$*" in *nodejs*) [ ! -f "$HOME/no-runtime" ] || exit 1 ;; esac ;;
    'sudo apt-get '*'yt-dlp '*|'sudo pacman -S '*'yt-dlp>'*)
        [ ! -f "$HOME/video-failure" ] || exit 1 ;;
    'apt-cache -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/wobbegong.sources -o Dir::Etc::sourceparts=- -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= madison wobbegong')
        case "${failure:-}" in
            empty) exit 0 ;;
            older) version=0.1.2-1 ;;
            *) version=0.1.3-1 ;;
        esac
        echo "wobbegong | $version | source" ;;
    'dpkg --compare-versions 0.1.3-1 ge 0.1.3-1') exit 0 ;;
    'dpkg --compare-versions 0.1.4-1 gt 0.1.3-1') exit 0 ;;
    'dpkg --compare-versions 0.1.2-1 ge 0.1.3-1') exit 1 ;;
    'dpkg-query -W -f=${db:Status-Status} ${db:Status-Eflag} ${Version} wobbegong')
        grep -q '^sudo .*install -y .*wobbegong=0\.1\.3-1$' "$HOME/calls" || exit 1
        echo 'installed ok 0.1.3-1' ;;
    'pacman -Q wobbegong')
        grep -Eq '^sudo .*pacman (-Syu |--config )' "$HOME/calls" || exit 1
        echo 'wobbegong 0.1.3-1' ;;
    'pacman -Qq')
        [ "${failure:-}" != database ] || exit 1
        echo pacman ;;
    'systemctl --user is-enabled '*)
        if [ -f "$HOME/unit-state" ]; then cat "$HOME/unit-state"; exit 1; fi
        echo not-found; exit 1 ;;
    'systemctl --user is-active --quiet '*)
        if [ -f "$HOME/skipped" ]; then exit 3; fi ;;
    'ss -H -ltn '*)
        if [ -f "$HOME/busy" ]; then echo 'LISTEN 0 32 0.0.0.0:19410 0.0.0.0:*'; fi ;;
    'ip -o addr show up scope global') cat "$HOME/addresses" ;;
    'ip -4 route show default') echo 'default via 192.168.1.1 dev wlan0 proto dhcp metric 600' ;;
    'gpg '*) awk -F"'" '/^publisher=/ {print "pub:"; print "fpr:::::::::" $2 ":"}' /installer ;;
    'sudo tee '*) cat >/dev/null ;;
    'systemctl is-enabled --quiet wobbegong-only-updates.timer') [ ! -f "$HOME/disabled" ] ;;
    'systemctl --system show --property=DropInPaths '*)
        if [ -e "$HOME/drop-in" ]; then echo /etc/systemd/system/wobbegong-only-updates.service.d/change.conf; fi ;;
    # Fake sudo cannot change uid in the sandbox. Keep all actual file mode/link checks.
    'stat -c %u:%a /etc/wobbegong'*) exec /usr/bin/real-stat -c '0:%a' "$3" ;;
    'stat '*) exec /usr/bin/real-stat "$@" ;;
    'wbg vault list --selected')
        printf '%s\n' '[{' '  "data_dir": "/home/tester/desktop",' '  "vault_status": "missing"' '}]' ;;
    'wbg status') exit 1 ;;
    'wbg desktop') [ ! -f "$HOME/skipped" ] || exit 1 ;;
    'wobbegong '*) ;;
    'wbg ui url') echo http://127.0.0.1:28421/ ;;
    'wbg relay trust '*) exit 1 ;;
    'wbg '*' router links') [ -f "$HOME/links" ] && cat "$HOME/links" ;;
    'wbg '*' relay fingerprint'|'wbgd '*|'systemctl '*|'systemd-run '*|'sudo '*|'curl '*) ;;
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
        for name in "sh id uname awk grep cat mkdir mktemp rm cmp cp install tee stat chmod".split():
            binary = shutil.which(name)
            if not binary:
                raise unittest.SkipTest(f"Missing installer prerequisite: {name}")
            target = "real-stat" if name == "stat" else name
            cls.base.extend(["--ro-bind", Path(binary).resolve(), f"/usr/bin/{target}"])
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

    def sandbox(self, *args, answers="", expected=0, missing_wbgd=False):
        # Writable mounts are all inside the disposable test directory.
        command = [
            *self.base, "--bind", self.home, "/home/tester", "--chdir", "/home/tester",
            "--bind", self.home / "etc", "/etc", "--tmpfs", "/var/tmp",
            "--ro-bind", self.home / "os-release", "/etc/os-release",
            "--ro-bind", self.home / "passwd", "/etc/passwd", "--ro-bind", INSTALLER, "/installer",
        ]
        (self.home / "etc/systemd/system").mkdir(exist_ok=True, parents=True)
        menu = self.home / "menu.desktop"
        if menu.exists():
            command.extend(["--setenv", "DISPLAY", ":99", "--ro-bind", menu,
                            "/usr/share/applications/org.wobbegong.Wobbegong.desktop"])
        for name in "ip ss sudo systemctl systemd-run curl gpg wbg wbgd wobbegong dpkg-query dpkg apt-cache apt-get pacman vercmp stat".split():
            if missing_wbgd and name == "wbgd":
                continue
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
        self.assertNotIn("yt-dlp", calls)
        self.assertCountEqual(
            self.config.read_text().splitlines(),
            ["WBG_ROUTER_LISTEN=192.168.1.50:19410", "WBG_ROUTER_BOOTSTRAP=none",
             "WBG_ROUTER_INTERFACE=wlan0"],
        )
        self.assertNotIn("wbg relay trust", calls)
        self.assertNotIn("router links", calls)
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

    def test_skipped_service_never_reports_a_ready_router_or_headless_client(self):
        # ExecCondition can skip the start while enable --now succeeds.
        (self.home / "skipped").touch()
        calls = self.install("\n\n", expected=1)
        self.assertIn("enable --now wobbegong-router.service", calls)
        self.assertIn("Router is not running", self.output)
        self.assertNotIn("Router listening", self.output)
        self.assertNotIn("relay fingerprint", calls)
        self.sandbox("/installer", "--headless", "--manual-updates", expected=1)
        calls = (self.home / "calls").read_text()
        self.assertIn("enable --now wobbegong-headless.service", calls)
        self.assertIn("Headless service is not running", self.output)
        self.assertNotIn("wbg ui url", calls)

    def test_retry_wildcard_and_unassigned_address_then_choose_another_interface(self):
        self.install("0.0.0.0\n192.168.1.1\n10.1.0.2:20000\n\n")
        self.assertIn("WBG_ROUTER_LISTEN=10.1.0.2:20000\n", self.config.read_text())

    def test_unreachable_upstream_can_retry_then_choose_independent(self):
        calls = self.install("\n192.168.1.60\nr\ni\n")
        self.assertEqual(calls.count("wbg relay trust 192.168.1.60"), 2)
        self.assertIn("WBG_ROUTER_BOOTSTRAP=none\n", self.config.read_text())

    def test_upstream_connection_and_return_approval_are_separate(self):
        self.config.parent.mkdir(parents=True)
        self.config.write_text("WBG_ROUTER_LISTEN=10.1.0.2:19410\n"
                               "WBG_ROUTER_BOOTSTRAP=10.1.0.3:19410#AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\n")
        connected = "10.1.0.3:19410  SHA256:upstream  outgoing  connected  "
        for links, expected, approval in (
            ("Waiting for the pinned upstream. The router retries automatically.", "Still connecting", True),
            (connected + "ask the upstream operator to approve this router", "Connected to 10.1.0.3:19410", True),
            (connected + "return forwarding available", "return forwarding available", False),
            (connected + "return check timed out", "return check timed out", False),
            (None, "Could not confirm", False),
        ):
            with self.subTest(links=links):
                report = self.home / "links"
                if links is None:
                    report.unlink()
                else:
                    report.write_text("10.1.0.4:19410  SHA256:other  incoming  connected\n" + links + "\n")
                calls = self.install("")
                self.assertIn(expected, self.output)
                self.assertIn("wbg router links", self.output)
                self.assertEqual("wbg router approve" in self.output, approval)
                self.assertNotIn("router approve", calls)
                self.assertNotIn("SHA256:", self.output)

    def test_rerun_preserves_router_and_enables_silent_updates(self):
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
        self.assertIn("enable --now wobbegong-only-updates.timer", calls)

    def test_declining_arch_upgrade_continues_with_only_wobbegong(self):
        for answer in ("", "n", "No", "invalid\nn"):
            with self.subTest(answer=answer):
                (self.home / "calls").write_text("")
                calls = self.install("\n\n" + answer + "\n", arch=True)
                self.assertIn("Continuing with Wobbegong only", self.output)
                self.assertIn("pacman --config /etc/pacman.d/wobbegong.conf --arch x86_64 --sync --refresh", calls)
                self.assertNotIn("-Syu", calls)
                self.assertIn("enable --now wobbegong-router.service", calls)
                self.config.unlink()

    def test_quit_or_missing_input_cancels_before_package_setup(self):
        for answer in ("q\n", ""):
            calls = self.install("\n\n" + answer, arch=True, expected=1)
            self.assertIn("Setup cancelled", self.output)
            self.assertNotIn("sudo ", calls)
            self.assertFalse(self.config.exists())

    def test_desktop_setup_never_retries_a_rejected_activation_with_a_legacy_launcher(self):
        (self.home / "os-release").write_text("ID=debian\nVERSION_ID=13\n")
        menu = self.home / "menu.desktop"
        log = self.home / "calls"
        current = "wbg desktop"
        previous = "wobbegong --allow-pinned-remote-relays"
        for entry, launch, expected in (
            (current, current, 0),
            (previous, previous, 0),
            (current + " --unknown", previous + " --no-relay-discovery", 0),
            (current, current, 1),
        ):
            with self.subTest(entry=entry, rejected=bool(expected)):
                menu.write_text(f"[Desktop Entry]\nExec=/usr/bin/{entry}\n")
                if expected:
                    (self.home / "skipped").touch()
                log.write_text("")
                self.sandbox("/installer", "--desktop", answers="\n", expected=expected)
                self.assertEqual([line for line in log.read_text().splitlines()
                                  if line.startswith(("wbg desktop", "wobbegong "))], [launch])

    def unattended(self, *options, arch=False, answers="", expected=0, ubuntu=None):
        system = "ID=arch\n" if arch else "ID=debian\nVERSION_ID=13\n"
        if ubuntu:
            system = f"ID=ubuntu\nVERSION_ID={ubuntu}\n"
        (self.home / "os-release").write_text(system)
        log = self.home / "calls"
        log.write_text("")
        self.sandbox("/installer", "--unattended", *options, answers=answers, expected=expected)
        calls = log.read_text()
        if expected:
            self.assertNotIn("sudo ", calls)
            return
        privileged = [line.split() for line in calls.splitlines() if line.startswith("sudo ")]
        self.assertTrue(privileged)
        for args in privileged:
            self.assertEqual(args[1], "-n", args)
            if "apt-get" in args:
                self.assertEqual(args[2:4], ["DEBIAN_FRONTEND=noninteractive", "apt-get"])
                if "install" in args:
                    self.assertIn("--no-remove", args)
        if not arch:
            self.assertTrue(any("apt-get" in args and "install" in args and "wobbegong=0.1.3-1" in args
                                for args in privileged))
        return calls

    def test_unattended_requires_one_role_and_consistent_options_before_sudo(self):
        for options in ((), ("--headless", "--router"), ("--desktop", "--auto-updates", "--manual-updates"),
                        ("--desktop", "--ask-updates", "--auto-updates"), ("--repair",)):
            with self.subTest(options=options):
                self.unattended(*options, expected=1)

    def test_direct_package_upgrade_activates_and_removal_cleans_only_owned_units(self):
        # Execute real hooks in the networkless root, with a recording systemctl.
        self.base = [*self.base, "--dir", "/run/user/1000", "--dir", "/run/user/0",
                     "--dir", "/run/user/1bad"]
        layout = runpy.run_path(str(INSTALLER.with_name("native_layout.py")))
        for family in ("debian", "arch"):
            with self.subTest(family=family):
                root = self.home / "etc"
                for directory in ("apt/sources.list.d", "pacman.d", "systemd/system"):
                    (root / directory).mkdir(parents=True, exist_ok=True)
                (root / "pacman.conf").write_text("[options]\n")
                (self.home / "migration").write_text("success")
                calls = self.unattended("--desktop", "--manual-updates", "--wobbegong-only", arch=family == "arch")
                self.assertNotIn("apply-upgrade", calls)
                hooks = layout["package_hooks"](layout["PUBLIC"], family)
                for name, data in hooks.items():
                    (self.home / name).write_bytes(data)
                install = (["postinst", "configure", "0.1.8-1"] if family == "debian" else
                           ["-c", ". ./wobbegong.install && post_upgrade 0.1.9-1 0.1.8-1"])
                remove = (["prerm", "remove"] if family == "debian" else
                          ["-c", ". ./wobbegong.install && pre_remove 0.1.9-1"])
                log = self.home / "calls"
                log.write_text("")
                self.sandbox(*install)
                timer = root / "systemd/system/wobbegong-only-updates.timer"
                self.assertIn("enable --now wobbegong-only-updates.timer", log.read_text(), self.output)
                self.assertEqual([line for line in log.read_text().splitlines() if "apply-upgrade" in line],
                                 ["systemd-run --user --machine=1000@.host --no-ask-password --no-block "
                                  "--quiet --collect --unit=wobbegong-apply-update /usr/bin/wbg updates apply-upgrade"])
                self.assertIn("OnCalendar=*-*-* *:00/15:00", timer.read_text())
                self.assertIn("AccuracySec=1s\n", timer.read_text())
                self.assertEqual((root / "wobbegong/update-mode").read_text(), "automatic\n")
                self.assertNotRegex(log.read_text(), r"(?m)^(?:sudo|apt-get|pacman) ")
                original = timer.read_text()
                timer.write_text(original + "# local edit\n")
                self.sandbox(*install)
                self.sandbox(*remove)
                self.assertEqual(timer.read_text(), original + "# local edit\n")
                timer.write_text(original)
                self.sandbox(*remove)
                self.assertFalse(timer.exists() or timer.with_suffix(".service").exists())
                self.assertFalse((root / "wobbegong/update-mode").exists())

    def test_ubuntu_unattended_checks_command_access_without_a_sudo_ticket(self):
        self.unattended("--headless", ubuntu="25.10", expected=1)
        calls = self.unattended("--headless", ubuntu="26.04")
        self.assertIn("sudo -n /usr/bin/true", calls)
        self.assertIn("sudo -n chmod 0644 /etc/apt/sources.list.d/wobbegong.sources", calls)
        self.assertIn("enable --now wobbegong-headless.service", calls)

    def test_unattended_router_ignores_stdin_and_waits_without_a_private_address(self):
        calls = self.unattended("--router", answers="10.1.0.2:20000\n\ny\n")
        self.assertIn("WBG_ROUTER_LISTEN=192.168.1.50:19410\n", self.config.read_text())
        self.assertIn("WBG_ROUTER_BOOTSTRAP=none\n", self.config.read_text())
        self.assertNotIn("wbg relay trust", calls)
        self.assertIn("enable --now wobbegong-router.service", calls)
        self.assertIn("enable --now wobbegong-only-updates.timer", calls)
        self.config.unlink()
        self.addresses.write_text("2: eth0    inet 203.0.113.17/24 scope global eth0\n")
        calls = self.unattended("--router")
        self.assertIn("WBG_ROUTER_LISTEN=\n", self.config.read_text())
        self.assertIn("--no-block wobbegong-router.service", calls)
        self.assertNotIn("Router listening", self.output)

    def test_unattended_client_roles_preserve_selection_and_migrate_managed_updates(self):
        (self.home / "migration").write_text("success")
        (self.home / "etc/apt/sources.list.d").mkdir(parents=True)
        setting = self.home / "etc/apt/apt.conf.d/52wobbegong-updates"
        setting.parent.mkdir()
        setting.write_text("saved preference")
        selected = self.config.with_name("headless-vault.path")
        selected.parent.mkdir(parents=True)
        selected.write_text("/home/tester/vault")
        vault = self.home / "vault/vault.db"
        vault.parent.mkdir()
        vault.write_text("existing account")
        calls = self.unattended("--headless")
        self.assertIn("wbg --service-vault vault list --selected", calls)
        self.assertIn("enable --now wobbegong-headless.service", calls)
        self.assertNotIn("ui access-code", calls)
        self.assertEqual(selected.read_text(), "/home/tester/vault")
        self.assertEqual(vault.read_text(), "existing account")
        self.assertEqual(setting.read_text(), "saved preference")
        self.unattended("--desktop", "--manual-updates", expected=1)
        self.assertEqual(setting.read_text(), "saved preference")
        setting.write_text(APT_ORIGIN)
        calls = self.unattended("--desktop", "--manual-updates")
        self.assertNotRegex(calls, r"(?m)^(wobbegong |wbg desktop)")
        self.assertFalse(setting.exists())
        (self.home / "etc/systemd/system").mkdir(parents=True, exist_ok=True)
        marker = self.home / "etc/wobbegong/update-mode"
        self.assertEqual(marker.read_text(), "manual\n")
        calls = self.unattended("--desktop", "--auto-updates")
        self.assertNotIn("unattended-upgrades", calls)
        self.assertFalse(setting.exists())
        self.assertEqual(marker.read_text(), "automatic\n")
        self.assertIn("enable --now wobbegong-only-updates.timer", calls)
        calls = self.unattended("--update-only", "--ask-updates")
        self.assertEqual(marker.read_text(), "ask\n")
        self.assertIn("disable --now wobbegong-only-updates.timer", calls)
        calls = self.unattended("--update-only")
        self.assertEqual(marker.read_text(), "automatic\n")
        self.assertIn("enable --now wobbegong-only-updates.timer", calls)

    def test_fresh_and_existing_setups_do_not_prompt_for_updates(self):
        (self.home / "migration").write_text("fresh")
        (self.home / "etc/apt/sources.list.d").mkdir(parents=True)
        (self.home / "etc/systemd/system").mkdir(parents=True)
        (self.home / "os-release").write_text("ID=debian\nVERSION_ID=13\n")
        (self.home / "menu.desktop").write_text("Exec=/usr/bin/wbg desktop\n")
        marker = self.home / "etc/wobbegong/update-mode"
        for options, selected in (([], "automatic"), (["--ask-updates"], "ask"), ([], "automatic"),
                                  (["--manual-updates"], "manual"), ([], "automatic")):
            (self.home / "calls").write_text("")
            self.sandbox("/installer", "--desktop", *options)
            self.assertNotIn("How should this computer update", self.output)
            self.assertEqual(marker.read_text(), selected + "\n")
            self.assertEqual(marker.stat().st_mode & 0o777, 0o644)
            self.assertEqual((self.home / "etc/systemd/system/wobbegong-only-updates.timer").exists(),
                             selected == "automatic")
            (self.home / "migration").write_text("success")

    def test_update_policy_changes_only_recognize_single_installer_files(self):
        (self.home / "migration").write_text("success")
        root = self.home / "etc"
        for directory in ("apt/sources.list.d", "apt/apt.conf.d", "pacman.d", "systemd/system"):
            (root / directory).mkdir(parents=True)
        (root / "pacman.conf").write_text("[options]\n")
        apt = root / "apt/apt.conf.d/52wobbegong-updates"
        timer = root / "systemd/system/wobbegong-arch-updates.timer"
        for arch in (False, True):
            options = ["--desktop"] + (["--accept-system-upgrade"] if arch else [])
            if arch:
                timer.write_text(ARCH_TIMER)
                timer.with_suffix(".service").write_text(
                    "[Unit]\nDescription=Apply scheduled pacman system updates\nWants=network-online.target\n"
                    "After=network-online.target\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/pacman -Syu --noconfirm\n")
            else:
                for line in ('APT::Periodic::Update-Package-Lists "1";\n',
                             'APT::Periodic::Unattended-Upgrade "1";\n'):
                    apt.write_text(APT_ORIGIN + line)
                    self.unattended(*options, "--auto-updates")
                    self.assertFalse(apt.exists())
            calls = self.unattended(*options, "--auto-updates", arch=arch)
            self.assertNotIn("enable --now wobbegong-arch-updates.timer", calls)
            self.assertNotIn("apt-daily", calls)
            self.assertIn("enable --now wobbegong-only-updates.timer", calls)
            if arch:
                self.assertEqual(timer.read_text(), ARCH_TIMER)
                policies = [timer, timer.with_suffix(".service")]
            else:
                apt.write_text(APT_ORIGIN)
                policies = [apt, root / "wobbegong/update-mode"]
            defaults = {path: path.read_text() for path in policies}
            for path, default in defaults.items():
                with self.subTest(policy=path.name):
                    path.write_text(default + "# site policy\n")
                    for flag in ("--auto-updates", "--manual-updates", "--ask-updates"):
                        self.unattended(*options, flag, arch=arch, expected=1)
                        self.assertIn(path.name, self.output)
                        self.assertEqual(path.read_text(), default + "# site policy\n")
                    other = path.with_name("other")
                    other.write_text(default)
                    path.unlink()
                    path.symlink_to(other.name)
                    self.unattended(*options, "--auto-updates", arch=arch, expected=1)
                    self.assertTrue(path.is_symlink())
                    self.assertEqual(other.read_text(), default)
                    other.unlink()
                    self.unattended(*options, "--manual-updates", arch=arch, expected=1)
                    path.unlink()
                    path.write_text(default)
                    other.hardlink_to(path)
                    self.unattended(*options, "--auto-updates", arch=arch, expected=1)
                    other.unlink()
            calls = self.unattended(*options, "--manual-updates", arch=arch)
            if arch:
                self.assertIn("disable --now wobbegong-arch-updates.timer", calls)
            else:
                self.assertFalse(apt.exists())

    def test_unattended_refuses_a_busy_port_and_respects_stopped_roles(self):
        (self.home / "busy").touch()
        self.unattended("--router", expected=1)
        self.assertIn("already in use", self.output)
        self.assertFalse(self.config.exists())
        unit = self.home / "unit-state"
        unit.write_text("masked")
        self.unattended("--headless", expected=1)
        self.assertIn("masked", self.output)
        self.config.parent.mkdir(parents=True)
        settings = "WBG_ROUTER_LISTEN=192.168.1.50:20000\nWBG_ROUTER_BOOTSTRAP=none\n"
        self.config.write_text(settings)
        unit.write_text("disabled")
        calls = self.unattended("--router")
        self.assertEqual(self.config.read_text(), settings)
        self.assertNotIn("enable --now wobbegong-router.service", calls)
        self.assertNotIn("enable-linger", calls)

    def test_settings_check_reports_local_failures_before_downloading(self):
        (self.home / "os-release").write_text("ID=arch\n")
        self.base = [*self.base, "--setenv", "WBG_UPDATE_CHECK_FORMAT", "state-v2",
                     "--ro-bind", self.home / "stub", "/var/lib/pacman/db.lck"]
        self.sandbox("/installer", "--check-system", expected=1)
        self.assertTrue(self.output.startswith("pacman-busy\n"), self.output)
        self.sandbox("/installer", "--check-portable", "stable", expected=1)
        self.assertTrue(self.output.startswith("missing-flock\n"), self.output)
        self.assertFalse((self.home / "calls").exists())

    def test_video_helper_is_optional_and_only_for_fresh_unrestricted_desktops(self):
        calls = self.unattended("--desktop")
        self.assertRegex(calls, r"(?m)^sudo .*apt-get --no-remove .*satisfy yt-dlp .*nodejs")
        (self.home / "no-runtime").touch()
        calls = self.unattended("--desktop")
        self.assertRegex(calls, r"(?m)^sudo .*satisfy yt-dlp \(>= 2025\.11\.12\)$")
        (self.home / "no-video").touch()
        calls = self.unattended("--desktop")
        self.assertNotRegex(calls, r"(?m)^sudo .*yt-dlp")
        self.assertIn("Open local copy", self.output)
        self.assertIn("Desktop installed", self.output)
        (self.home / "video-failure").touch()
        calls = self.unattended("--desktop", "--accept-system-upgrade", arch=True)
        self.assertIn("pacman -S --needed --noconfirm extra/yt-dlp>=2025.11.12", calls)
        self.assertIn("Open local copy", self.output)
        self.assertIn("Desktop installed", self.output)
        for arch in (False, True):
            self.assertNotIn("yt-dlp", self.unattended("--desktop", "--wobbegong-only", arch=arch))
        self.assertNotIn("yt-dlp", self.unattended("--headless"))

    def test_unattended_arch_upgrade_needs_separate_consent_and_schedules_only_wobbegong(self):
        self.unattended("--desktop", "--auto-updates", arch=True, answers="y\n", expected=1)
        calls = self.unattended("--desktop", "--accept-system-upgrade", arch=True)
        transactions = [line.split() for line in calls.splitlines() if " pacman -Syu " in line]
        self.assertEqual(len(transactions), 1)
        self.assertIn("--noconfirm", transactions[0])
        self.assertIn("wobbegong/wobbegong", transactions[0])
        self.assertIn("pacman -Qq\n", calls)
        self.assertEqual(calls.count("pacman -Q wobbegong\n"), 2)
        self.assertGreater(calls.rindex("pacman -Q wobbegong"), calls.index("pacman -Syu"))
        self.assertNotRegex(calls, r"(?m)^sudo .*wobbegong-arch-updates\.(timer|service)")

    def test_update_only_never_falls_back_to_a_system_upgrade(self):
        root = self.home / "etc"
        for directory in ("apt/sources.list.d", "apt/apt.conf.d", "pacman.d", "systemd/system"):
            (root / directory).mkdir(parents=True)
        (root / "pacman.conf").write_text("[options]\n")
        timer = root / "systemd/system/wobbegong-only-updates.timer"
        service = timer.with_suffix(".service")
        migration = self.home / "migration"
        for arch in (False, True):
            with self.subTest(arch=arch):
                migration.write_text("success")
                old = (timer.with_name("wobbegong-arch-updates.timer") if arch else
                       root / "apt/apt.conf.d/52wobbegong-updates")
                old.write_text(ARCH_TIMER if arch else APT_ORIGIN)
                scoped = ("pacman --config /etc/pacman.d/wobbegong.conf --arch x86_64 --sync --refresh"
                          if arch else "Dir::Etc::sourcelist=/etc/apt/sources.list.d/wobbegong.sources -o Dir::Etc::sourceparts=-")
                calls = self.unattended("--desktop", "--wobbegong-only", arch=arch)
                self.assertIn(scoped, calls)
                self.assertNotIn("-Syu", calls)
                calls = self.unattended("--update-only", arch=arch)
                self.assertNotIn("yt-dlp", calls)
                self.assertNotRegex(calls, r"(?m)^(wbg |curl |gpg |systemctl --user |sudo .* pacman-key )")
                self.assertEqual(old.exists(), arch)
                self.assertIn("enable --now wobbegong-only-updates.timer", calls)
                self.assertIn("OnCalendar=*-*-* *:00/15:00", timer.read_text())
                self.assertIn(scoped, calls)
                if arch:
                    self.assertIn("--needed wobbegong/wobbegong>=0.1.3-1", calls)
                else:
                    self.assertIn("--only-upgrade", calls)
                    self.assertIn("APT::Get::List-Cleanup=false", calls)
                    self.assertEqual(calls.count(scoped), 3)
                (self.home / "calls").write_text("")
                self.sandbox("/installer", "--repair", "--wobbegong-only")
                self.assertIn("--refresh wobbegong/wobbegong>=" if arch else "--reinstall",
                              (self.home / "calls").read_text())
                if arch:
                    (self.home / "calls").write_text("")
                    self.sandbox("/installer", "--repair", answers="w\n")
                    self.assertIn(scoped, (self.home / "calls").read_text())
                    self.assertNotIn("-Syu", (self.home / "calls").read_text())
                calls = self.unattended("--update-only", "--auto-updates", arch=arch)
                self.assertIn("enable --now wobbegong-only-updates.timer", calls)
                self.assertIn("OnCalendar=*-*-* *:00/15:00\n", timer.read_text())
                self.assertNotIn("RandomizedDelaySec=30m", timer.read_text())
                self.assertIn("Persistent=true\n", timer.read_text())
                self.assertIn(scoped, service.read_text())
                self.assertIn("wobbegong/wobbegong>=$2" if arch else "--only-upgrade", service.read_text())
                self.assertNotRegex(calls + service.read_text(), r"-Syu|apt-daily|unattended-upgrades")
                if arch:
                    self.assertIn("disable --now wobbegong-arch-updates.timer", calls)
                else:
                    self.assertFalse(old.exists())
                schedule = timer.read_text()
                for daily in (DAILY_TIMER, DAILY_TIMER.replace("30m\n", "30m\nPersistent=true\n")):
                    timer.write_text(daily)
                    flag = self.home / "drop-in"
                    flag.touch()
                    self.unattended("--update-only", arch=arch)
                    self.assertEqual(timer.read_text(), daily)
                    flag.unlink()
                    disabled = self.home / "disabled"
                    disabled.touch()
                    calls = self.unattended("--update-only", arch=arch)
                    disabled.unlink()
                    self.assertEqual(timer.read_text(), schedule)
                    self.assertIn("enable --now wobbegong-only-updates.timer", calls)
                    timer.write_text(daily)
                    self.unattended("--update-only", "--auto-updates", arch=arch)
                    self.assertEqual(timer.read_text(), schedule)
                timer.write_text(schedule.replace("Persistent=true", "Persistent=false"))
                self.unattended("--update-only", "--auto-updates", arch=arch, expected=1)
                self.unattended("--update-only", arch=arch)
                self.assertIn("Persistent=false", timer.read_text())
                timer.write_text(schedule)
                original = service.read_text()
                service.write_text(original + "# custom\n")
                self.unattended("--update-only", "--manual-updates", arch=arch, expected=1)
                self.assertIn("customized", self.output)
                service.write_text(original)
                calls = self.unattended("--update-only", "--manual-updates", arch=arch)
                self.assertIn("disable --now wobbegong-only-updates.timer", calls)
                self.assertFalse(service.exists() or timer.exists())
                for fault in ("dependencies", "downgrade" if arch else "older", "missing"):
                    migration.write_text(fault)
                    log = self.home / "calls"
                    log.write_text("")
                    self.sandbox("/installer", "--update-only", "--auto-updates", expected=1)
                    self.assertNotRegex(log.read_text(), r"-Syu|apt-get update|unattended-upgrades|enable --now")
                    if fault == "dependencies":
                        self.assertIn("No full upgrade was attempted", self.output)
                self.unattended("--update-only", "--accept-system-upgrade", arch=arch, expected=1)
                self.unattended("--router", "--update-only", arch=arch, expected=1)

    def test_feed_migration_is_reversible_until_the_package_installs(self):
        self.exercise_feed_migration(repair=False)

    def test_repair_only_reinstalls_an_existing_package_from_the_signed_feed(self):
        self.exercise_feed_migration(repair=True)

    def test_saved_system_withdrawal_covers_setup_repair_and_offline_updates(self):
        self.base = self.base.copy()
        for tool in ("python3", "flock"):
            path = Path("/usr/bin") / tool
            if not path.is_file():
                self.skipTest(f"Missing system notice prerequisite: {tool}")
            self.base.extend(["--ro-bind", path.resolve(), path])
        # Simulate the private record already saved by a successful --check-system.
        publisher = next(line.split("'")[1] for line in INSTALLER.read_text().splitlines()
                         if line.startswith("publisher="))
        state = self.home / ".local/state/wobbegong-installer"
        state.mkdir(mode=0o700, parents=True)
        portable = state / f"stable-x86_64-{publisher}.through"
        native = state / f"native-stable-x86_64-{publisher}.through"
        portable.write_text("0.1.9-1")
        portable.chmod(0o600)
        etc = self.home / "etc"
        (etc / "apt/sources.list.d").mkdir(parents=True)
        (etc / "pacman.d").mkdir()
        (etc / "pacman.conf").write_text("[options]\n")
        system = self.home / "os-release"
        system.write_text("ID=debian\nVERSION_ID=13\n")
        log = self.home / "calls"

        def invoke(*args, outcome="success", expected=1):
            log.write_text("")
            (self.home / "migration").write_text(outcome)
            self.sandbox("/installer", *args, answers="y\n", expected=expected)
            return log.read_text()

        setup = ("--unattended", "--desktop")
        self.assertIn("install -y wobbegong=0.1.3-1", invoke(*setup, expected=0))
        native.write_text("0.1.3-1")
        native.chmod(0o600)
        for args in (setup, ("--repair",)):
            with self.subTest(args=args):
                calls = invoke(*args)
                self.assertIn("withdrawn", self.output.lower())
                self.assertNotRegex(calls, r"apt-get .*install |enable --now|daemon-reload")
        native.write_text("0.1.4-1")
        for action, destination in (("--offline-update", "."), ("--prepare-offline", "transfer")):
            with self.subTest(action=action):
                calls = invoke(action, "0.1.4-1", destination)
                self.assertIn("withdrawn", self.output.lower())
                self.assertNotRegex(calls, r"sudo |curl ")
        self.assertFalse((self.home / "transfer").exists())

        system.write_text("ID=manjaro\n")
        native.write_text("0.1.3-1")
        calls = invoke(*setup, "--accept-system-upgrade", outcome="stale")
        self.assertIn("wobbegong/wobbegong>0.1.3-1", calls)
        after_upgrade = calls.split("pacman -Syu", 1)[1]
        self.assertIn("vercmp 0.1.3-1 0.1.3-1", after_upgrade)
        self.assertIn("in the withdrawn range", self.output.lower())
        self.assertNotIn("Desktop installed", self.output)
        calls = invoke("--repair", expected=0)
        self.assertIn("sudo pacman -Syu wobbegong/wobbegong>0.1.3-1", calls)
        self.assertIn("vercmp 0.1.4-1 0.1.3-1", calls)
        native.write_text("0.1.2-1")
        calls = invoke("--repair", expected=0)
        self.assertIn("sudo pacman -Syu wobbegong/wobbegong>=0.1.3-1", calls)
        self.assertIn("vercmp 0.1.4-1 0.1.2-1", calls)

    def test_interrupted_debian_install_stops_before_package_or_service_changes(self):
        (self.home / "os-release").write_text("ID=debian\nVERSION_ID=13\n")
        calls = self.home / "calls"
        for state, options in (("unpacked", ("--repair",)),
                               ("half-configured", ("--router", "--unattended")),
                               ("reinstreq", ("--offline-update", "0.1.4-1", "."))):
            with self.subTest(state=state):
                (self.home / "migration").write_text(state)
                calls.write_text("")
                self.sandbox("/installer", *options, expected=1)
                self.assertIn("dpkg --audit", self.output)
                self.assertNotIn("requires an installed", self.output)
                self.assertEqual([line.split()[0] for line in calls.read_text().splitlines()], ["dpkg-query"])
                self.assertFalse(self.config.exists())

    def test_repair_refuses_role_and_update_flags_before_setup(self):
        (self.home / "os-release").write_text("ID=debian\nVERSION_ID=13\n")
        for options in (("--repair", "--router"), ("--desktop", "--repair"),
                        ("--repair", "--auto-updates"), ("--manual-updates", "--repair")):
            with self.subTest(options=options):
                self.sandbox("/installer", *options, expected=1)
                self.assertIn("Use --repair by itself", self.output)
                self.assertFalse((self.home / "calls").exists())

    def exercise_feed_migration(self, *, repair):
        root = self.home / "etc"
        old = "https://raw.githubusercontent.com/bouldinnathan/wobbegong-releases/refs/heads/packages"
        saved = {
            self.config: "WBG_ROUTER_LISTEN=10.1.0.2:20000\nWBG_ROUTER_BOOTSTRAP=none\n",
            self.home / ".local/state/wobbegong-router/node.key": "router identity",
            self.config.with_name("headless-vault.path"): "/home/tester/vault",
            self.home / "vault/vault.db": "existing account",
            root / "apt/apt.conf.d/52wobbegong-updates": "saved preference" if repair else APT_ORIGIN,
            root / "systemd/system/wobbegong-arch-updates.timer": "saved updates timer" if repair else ARCH_TIMER,
            root / "apt/sources.list.d/other.sources": "unrelated repository",
            root / "pacman.conf": "[options]\nInclude = /etc/pacman.d/other.conf\n",
            root / "pacman.d/other.conf": "[other]\n",
        }
        for path, content in saved.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        key = root / "apt/keyrings/wobbegong.gpg"
        key.parent.mkdir(parents=True)
        for arch in (False, True):
            source = root / ("pacman.d/wobbegong.conf" if arch else "apt/sources.list.d/wobbegong.sources")
            # The two test systems do not share installed systemd units.
            for suffix in ("service", "timer"):
                (root / f"systemd/system/wobbegong-only-updates.{suffix}").unlink(missing_ok=True)
            contents = (f"[wobbegong]\nSigLevel = Required DatabaseRequired TrustedOnly\nServer = {old}/arch/$arch\n"
                        if arch else f"Types: deb\nURIs: {old}/apt\nSuites: stable\nComponents: main\n"
                        "Architectures: amd64\nSigned-By: /etc/apt/keyrings/wobbegong.gpg\n")
            source.write_text(contents)
            (self.home / "os-release").write_text("ID=arch\n" if arch else "ID=debian\nVERSION_ID=13\n")
            role = "--router" if arch else "--headless"
            faults = ("key", "refresh", "signature", "cancel", "mixed", "success")
            incomplete = ()
            if repair:
                role = "--repair"
                incomplete = (("downgrade", "missing-wbgd") if arch else
                              ("missing-record", "wrong-version", "missing-wbgd", "incomplete"))
                faults = (("missing", "decline", "new-key-failure") if arch else
                          ("missing", "older", "signature", "interrupted")) + incomplete + ("success",)
            elif arch:
                faults += ("database", "missing-record", "downgrade")
            else:
                faults += ("empty", "older", "wrong-version")
            for fault in faults:
                with self.subTest(arch=arch, fault=fault):
                    (self.home / "migration").write_text(fault)
                    (self.home / "calls").write_text("")
                    original = contents + ("extra repository\n" if fault == "mixed" else "")
                    source.write_text(original)
                    # Start every case with the previous feed, key and pacman include list.
                    before = "original key"
                    key.write_text(before)
                    (root / "pacman.conf").write_text(saved[root / "pacman.conf"])
                    ok = fault == "success"
                    committed = ok or fault in incomplete
                    options = ["--manual-updates"] if not repair and fault in ("empty", "downgrade", "missing-record") else []
                    self.sandbox("/installer", role, *options, answers="q\n" if fault == "decline" else "y\n\n" if arch else "\n",
                                 expected=0 if ok else 1, missing_wbgd=fault == "missing-wbgd")
                    calls = (self.home / "calls").read_text()
                    if fault in incomplete:
                        self.assertIn("before restarting", self.output)
                    if fault in ("incomplete", "interrupted"):
                        self.assertIn("dpkg --audit", self.output)
                    if fault == "missing-wbgd":
                        self.assertIn("/usr/bin/wbgd", self.output)
                    self.assertEqual(source.read_text(), original.replace("wobbegong-releases", "Wobbegong")
                                     if committed else original)
                    self.assertEqual(key.read_text(), "public-key\n" if committed and not arch else before)
                    for path, content in saved.items():
                        if not repair and not arch and ok and path.name == "52wobbegong-updates":
                            self.assertFalse(path.exists())
                            path.write_text(content)
                            continue
                        extra = "\nInclude = /etc/pacman.d/wobbegong.conf\n" if (
                            committed and arch and path == root / "pacman.conf") else ""
                        self.assertEqual(path.read_text(), content + extra)
                    if repair:
                        self.assert_repair_calls(calls, arch, fault)
                    elif arch and fault == "database":
                        self.assertIn("Check the pacman database", self.output)
                        self.assertNotIn("sudo ", calls)
                        self.assertNotIn("curl ", calls)
                    elif arch and fault in ("missing-record", "downgrade"):
                        self.assertIn("before restarting", self.output)
                        self.assertNotRegex(calls, r"loginctl|daemon-reload|(?:enable|disable) --now|sudo .*wobbegong-arch-updates")
                    elif ok:
                        self.assertIn(f"enable --now wobbegong-{role[2:]}.service", calls)
                        if not arch:
                            self.assertIn("sudo apt-get install -y wobbegong=0.1.3-1\n", calls)
                            self.assertIn("wbg --service-vault ui url", calls)
                    else:
                        self.assertNotIn("enable --now", calls)
                        if fault in ("empty", "older", "wrong-version"):
                            self.assertNotIn("Restart it when ready", self.output)
                            self.assertNotRegex(calls, r"loginctl|daemon-reload|ui url|sudo .*52wobbegong-updates")
                            if fault == "wrong-version":
                                self.assertIn("did not install the offered", self.output)
                            else:
                                self.assertIn("security advisory", self.output)
                                self.assertNotIn("sudo apt-get install", calls)
                    if arch and not repair and fault in ("success", "downgrade", "missing-record"):
                        self.assertIn("sudo pacman -Syu --needed wobbegong/wobbegong>=0.1.3-1\n", calls)
                        if fault != "missing-record":
                            current = "0.1.2-1" if fault == "downgrade" else "0.1.4-1"
                            self.assertIn(f"vercmp {current} 0.1.3-1", calls)
                    if fault != "new-key-failure":
                        self.assertNotIn("pacman-key --add", calls)
                    if fault in ("key", "mixed"):
                        self.assertNotIn("sudo pacman-key", calls)
                        self.assertNotIn("sudo apt-get", calls)

    def assert_repair_calls(self, calls, arch, fault):
        self.assertEqual("Package repair complete." in self.output, fault == "success")
        self.assertNotIn("Enter keeps", self.output)
        self.assertNotRegex(calls, r"(?m)^(?:sudo )?(?:wbg|wbgd|wobbegong|systemctl|loginctl|ip) ")
        self.assertNotIn("unattended-upgrades", calls)
        self.assertNotIn("52wobbegong-updates", calls)
        self.assertNotIn("wobbegong-arch-updates", calls)
        self.assertIn("pacman -Q wobbegong" if arch else "dpkg-query -W", calls)
        if arch and fault != "missing":
            prompt = self.output.index("Upgrade the entire system? [y = full upgrade, N/Enter = Wobbegong only, q = quit]")
            self.assertIn("changes system-wide package trust", self.output[:prompt])
            self.assertIn("That trust remains even if the package transaction fails", self.output[:prompt])
        if fault in ("missing", "decline"):
            self.assertNotIn("sudo ", calls)
            self.assertNotIn("curl ", calls)
            if fault == "decline":
                self.assertIn("ENTIRE system", self.output)
                self.assertIn("Setup cancelled", self.output)
            else:
                self.assertIn("Repair requires an installed public Wobbegong package", self.output)
            return
        transactions = [line for line in calls.splitlines()
                        if line.startswith(("sudo apt-get install ", "sudo pacman -S"))]
        if not arch:
            refreshes = [line for line in calls.splitlines()
                         if line.startswith("sudo apt-get ") and line.endswith(" update")]
            self.assertEqual(refreshes, [
                "sudo apt-get -o APT::Update::Error-Mode=any -o APT::Get::List-Cleanup=false "
                "-o Dir::Etc::sourcelist=/etc/apt/sources.list.d/wobbegong.sources "
                "-o Dir::Etc::sourceparts=- update"
            ])
        if fault == "older":
            self.assertIn("dpkg --compare-versions 0.1.2-1 ge 0.1.3-1", calls)
            self.assertIn("no current or newer Wobbegong package", self.output)
            self.assertEqual(transactions, [])
            return
        self.assertIn("gpg --homedir", calls)
        command = ("sudo pacman -Syu wobbegong/wobbegong>=0.1.3-1" if arch else
                   "sudo apt-get install -y --no-remove --reinstall "
                   "-o Dir::Etc::sourcelist=/etc/apt/sources.list.d/wobbegong.sources "
                   "-o Dir::Etc::sourceparts=- wobbegong=0.1.3-1")
        self.assertEqual(transactions, [command])
        if arch and fault in ("downgrade", "success"):
            current = "0.1.2-1" if fault == "downgrade" else "0.1.4-1"
            self.assertIn(f"vercmp {current} 0.1.3-1", calls)
        if fault == "new-key-failure":
            # Feed files roll back, but pacman's local trust change survives.
            keys = [line for line in calls.splitlines() if line.startswith("sudo pacman-key ")]
            self.assertEqual(len(keys), 3)
            self.assertRegex(keys[0], r"^sudo pacman-key --list-keys [0-9A-F]{40}$")
            self.assertRegex(keys[1], r"^sudo pacman-key --add .+/publisher\.gpg$")
            self.assertEqual(keys[2], keys[0].replace("--list-keys", "--lsign-key"))
            self.assertLess(calls.index(keys[2]), calls.index(command))


if __name__ == "__main__":
    unittest.main()
