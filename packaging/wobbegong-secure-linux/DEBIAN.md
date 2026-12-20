# Debian 13 private test package

This amd64 package installs Wobbegong Secure's desktop launcher, daemon, and
CLI with APT. It includes the **Wobbegong Secure Test** application menu
entry and a systemd user unit you can choose to enable.

## Build and install

Use a trusted committed checkout on Debian 13 with Python 3.11 or newer,
Rustup, Git, a C toolchain, Make, Perl, dpkg, and binutils. From the checkout,
build a test package into a new output directory.

```sh
python3 scripts/build_package.py debian --output-dir target/debian-test
```

For a downloaded test package, use the command that verifies the publisher
and approved commit before passing the checked bytes to APT.
[Signed package installation](../../DEVELOPMENT.md#install-a-signed-debian-or-arch-package)

From the checkout after a local build, paste this block.

```sh
(
  set -eu
  set -- target/debian-test/*.deb
  if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
    printf '%s\n' 'Expected one Debian package in target/debian-test.' >&2
    exit 1
  fi
  python3 scripts/smoke_desktop_package.py "$1" --commit "$(git rev-parse HEAD)"
  sudo apt install "./$1"
)
```

Open **Wobbegong Secure Test** from the application menu or run
`/usr/bin/wobbegong --offline`. Open the printed loopback URL if a browser
doesn't open. In a second terminal under the same user, run
`/usr/bin/wbg ui access-code` with the same vault options and paste the
one-use code into the browser. Then unlock or create a test account.
Install the optional `zenity` package to use the **Choose existing vault**
app menu action or `/usr/bin/wobbegong --offline --choose-vault`.

## Run headless

Close the desktop app before starting the same vault in headless mode.

```sh
/usr/bin/wobbegong --offline --no-open --ui-port 0
```

To run without a terminal on a systemd desktop, stop the foreground process
with **Ctrl+C**, then enable the packaged user unit.

```sh
systemctl --user daemon-reload
systemctl --user enable --now wobbegong-headless.service
```

Open the printed foreground URL or `http://127.0.0.1:28421/` for the service.
On the host, get a browser access code in a second terminal.

```sh
/usr/bin/wbg ui access-code
```

Paste the code into **Browser access code**, then unlock your vault. Use
`/usr/bin/wbg status` to check the account from the terminal. If you selected
an explicit vault for the service, add `--service-vault` before the command.
For a foreground launcher with `--profile` or `--data-dir`, pass the same
option to `wbg`.

The service starts with automatic relay connections off. To reconnect to saved
loopback relays after unlock, set `WBG_HEADLESS_OFFLINE_FLAG=` in
`${XDG_CONFIG_HOME:-$HOME/.config}/wobbegong/headless.env` and run
`systemctl --user restart wobbegong-headless.service`.

## Reinstall or remove

Stop the desktop or foreground process before reinstalling or removing the
package. If you enabled the user service, stop and disable it too.

```sh
systemctl --user disable --now wobbegong-headless.service
```

For an update from a downloaded package, use the same signed installation
command. To remove the program files, run the following command.

```sh
sudo apt remove wobbegong-secure-private
```

Your vault stays in your user data directory. Install and removal operate
only on files owned by the package.
