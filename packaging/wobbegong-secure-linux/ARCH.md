# Arch Linux private test package

The x86-64 package installs **Wobbegong Secure Test** in the application menu
and includes the encrypted vault client, daemon, CLI, and an optional systemd
user service.

## Build and install

Use an up-to-date Arch Linux x86-64 system with `base-devel`, Git, Python 3.11
or newer, and Rustup. Run the build as your regular user from a trusted, clean
Git checkout. Paste this block to build and install one fresh local package.

```sh
(
  set -eu
  python3 scripts/build_package.py arch --output-dir target/arch-test
  set -- target/arch-test/*.pkg.tar.zst
  if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
    printf '%s\n' 'Expected one Arch package in target/arch-test.' >&2
    exit 1
  fi
  python3 scripts/smoke_desktop_package.py "$1" --commit "$(git rev-parse HEAD)"
  sudo pacman -U "./$1"
)
```

For a downloaded test package, use the command that verifies the publisher
and approved commit before passing the checked bytes to pacman.
[Signed package installation](../../DEVELOPMENT.md#install-a-signed-debian-or-arch-package)

The builder creates a `PKGBUILD` and a checksum-pinned payload under
`target/arch-package/<version>/`. Rebuilding the same payload with the same
tools, package database, and recipe path yields the same package bytes.
`makepkg` records the build environment and paths in `.BUILDINFO`.

Open **Wobbegong Secure Test** from your application menu or run
`/usr/bin/wobbegong --offline`. If your browser stays closed, open the
loopback URL printed in the terminal. In a second terminal under the same user,
run `/usr/bin/wbg ui access-code` with the same vault options and paste the
one-use code into the browser. Then unlock or create a test account.
Install the optional `zenity` package to use the **Choose existing vault**
app menu action or `/usr/bin/wobbegong --offline --choose-vault`.

Pacman checks the glibc dependency recorded by the builder from the packaged
binaries. The installed `build.json` records that minimum.

## Run headless

Close the desktop app before opening the same vault headless.

```sh
/usr/bin/wobbegong --offline --no-open --ui-port 0
```

To run it as a systemd user service, stop the foreground process with
**Ctrl+C**, then enable the packaged unit.

```sh
(
  set -eu
  systemctl --user daemon-reload
  systemctl --user enable --now wobbegong-headless.service
)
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

Exit the app and foreground daemon before updating or removing the package.
If you enabled the user service, disable it first with
`systemctl --user disable --now wobbegong-headless.service`.

For an update from a downloaded package, use the same signed installation
command. To remove the program files, run the following command.

```sh
sudo pacman -R wobbegong-secure-private
```

Your vault stays in your user data directory.
