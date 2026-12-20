# Install the private Linux test build

Use an archive you built from the approved checkout or obtained through an
authorized test handoff. The included checksums detect damaged files. A local
unsigned archive needs separate source and handoff verification.

For a signed download, the repository's verification command accepts
`--install-linux`. It installs from the verified archive without a separate
extraction step. [Signed download instructions](https://github.com/bouldinnathan/Wobbegong/blob/dev/DEVELOPMENT.md#verify-a-privately-distributed-test-package)
Use `--install-linux-service` to install and enable headless startup at login.

From the extracted archive directory, paste this to install and start the
desktop app on Linux:

```sh
./install.sh &&
  "$HOME/.local/wobbegong-secure-private/bin/wobbegong" --offline
```

To reinstall or update from another approved archive, stop Wobbegong with
Ctrl+C, then paste the same block from that archive's extracted directory.
The installer verifies all three staged programs and swaps the complete
program directory. It checks that each staged program can print its version
on this host before replacing an existing installation. Your account vault
remains in its separate data folder.
When the build links to glibc, `build.json` lists the minimum version implied
by the binaries' ELF version requirements.
Reinstalling at the same path uses Python 3 and Linux filesystem support for
atomic directory exchange. You can choose a new program path if your existing
folder contains other files or your filesystem cannot exchange directories.
The installer uses Linux `flock` to prevent overlapping installs and removals.

If the Linux desktop startup offers **Find an existing vault**, use it to
browse to your old vault folder or search its parent before opening the login
screen. **Continue to the login screen** shows the status for the usual folder.
Open the printed loopback URL. A green **Vault files found** notice means
you can try your existing passphrase. If vault selection is unresolved,
the launcher exits with a clear instruction before opening the browser. For a custom
location, append `--data-dir` followed by the folder containing both
`vault.db` and the matching `vault.salt`.

From an extracted archive, install or reinstall and start the headless
client with one command. Stop any Wobbegong process using this vault first.

```sh
./install.sh --headless
```

The launcher prints its loopback URL and stays in the terminal until Ctrl+C.
For a named vault, append `--profile NAME`. For a vault stored elsewhere, use
`--data-dir` with the folder containing the vault and its salt.

Open the printed URL. To pair the browser, paste this into a second terminal,
using the same vault options as the launcher if you set any:

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" ui access-code
```

Paste the five-minute, single-use code into the browser. To check the vault
from the terminal:

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" status
```

Use the same vault options to list paired browsers.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" ui sessions
```

Match **Browser session** on the client's screen to the listed ID, then run
`wbg ui revoke-session ID` with the matching ID. Use `wbg ui cancel-code` to
cancel the unused code and keep paired browsers connected. `wbg ui revoke-access`
ends all browser sessions and cancels unused codes.

Unlock the same vault in that terminal. The prompt hides your passphrase.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" account unlock
```

For a fresh vault, run this instead and enter the new passphrase twice.
Choose a passphrase of at least eight characters.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" account create --alias reef-operator
```

For automation, pipe the passphrase from your secret manager with
`--passphrase-stdin`. For a daemon without a web UI, use `bin/wbgd --offline`
in place of `bin/wobbegong --offline --no-open --ui-port 0`.

To select a named profile, use the same option with `wobbegong`, `wbgd`, and
`wbg`. Place it before the CLI command, as in `wbg --profile work status`.
When the default vault is missing or incomplete, the app can find a sole
named profile automatically. If discovery needs a choice, use
`--profile NAME` or `--data-dir` with the folder containing the vault and its salt.

## Run as a Linux user service

On Linux with a systemd user session, stop the foreground app first. Paste
this from the extracted archive directory to install the programs, start the
service, and enable it at login.

```sh
./install.sh --headless-service
```

Run the same command from a newer archive to reinstall the default programs
and restart the packaged service. The installer updates earlier unmodified
versions of the bundled service unit. If you use a customized unit or one
from a native package, keep managing that unit separately. For a custom
program path, use the manual service setup below.

The installer waits until the browser listener is ready. If startup fails,
it restores the previous programs, service unit, and vault selection. It
restarts the previous service if it was running before installation. A failed
first install removes the programs and service files it added. Check the
service journal for the failed startup.
Open the browser URL printed by the installer, pair with the access code
command it prints, then unlock the vault. To find the address of a running
service, use `wbg ui url` with the same vault selection.
On the first managed installation the installer checks which vault the
launcher would select in your terminal. It remembers a complete existing
vault before starting the service. If discovery needs a choice, supply a
complete existing folder with `--data-dir`. With an empty setup, the service
uses its usual vault discovery. The service starts locked at login or after
a restart. It runs without opening a browser. The UI and CLI
remain local to the service machine. Follow the repository README’s SSH
forwarding instructions with the port from `wbg ui url --port` to open it on
a workstation.

To attach the archive service to a vault you already use, stop the app and
paste this instead. Enter the absolute directory containing both
`vault.db` and `vault.salt`.

```sh
(
  set -eu
  printf '%s' 'Existing vault folder: '
  IFS= read -r wbg_vault_dir
  ./install.sh --headless-service --data-dir "$wbg_vault_dir"
  "$HOME/.local/wobbegong-secure-private/bin/wbg" --service-vault ui access-code
)
```

For a signed download, pass the same `--data-dir` option to
`scripts/package_manifest.py --install-linux-service`. For a saved selection, use
`wbg --service-vault` for commands such as `status`, `account lock` and
`ui access-code`. The selection is stored in your private Wobbegong
configuration directory and takes precedence over `WBG_DATA_DIR`.
Reinstalling keeps the selection. If the vault moves or becomes unavailable,
the service stops before opening the browser listener. Supply the new folder
with the same install command to select it.

The service retries failed starts and unexpected exits. Systemd allows up to
four starts in 30 seconds before it stops retrying. A desktop launcher using
the same vault or another program using the UI port can prevent startup.
Check the service status and recent logs.

```sh
systemctl --user status wobbegong-headless.service
journalctl --user -u wobbegong-headless.service -n 30 --no-pager
```

After fixing the problem, clear the retry limit and start the service again.

```sh
systemctl --user reset-failed wobbegong-headless.service
systemctl --user start wobbegong-headless.service
```

For a custom program directory, run `./install.sh` with your chosen prefix.
Then use this from the archive directory if you do not already have a unit.
Create the configuration below before starting the service.

```sh
(
  set -eu
  wbg_units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  install -d "$wbg_units"
  if [ ! -e "$wbg_units/wobbegong-headless.service" ] &&
     [ ! -L "$wbg_units/wobbegong-headless.service" ]; then
    install -m 0644 wobbegong-headless.service "$wbg_units/"
  fi
  systemctl --user daemon-reload
)
```

For a custom program directory or UI port, or to configure a vault manually,
create `${XDG_CONFIG_HOME:-$HOME/.config}/wobbegong/headless.env` with only the
overrides you need. Use absolute paths and edit these example values.

```ini
WBG_HEADLESS_PROGRAM="/absolute/path/to/bin/wobbegong"
WBG_DATA_DIR="/absolute/path/to/vault"
WBG_HEADLESS_UI_PORT=28421
```

Set `WBG_DATA_DIR` to the folder containing `vault.db` and `vault.salt`.
Pass `--data-dir` with that same path when using `wbg` from a terminal.
Enable and start after creating the file. Use `systemctl --user restart
wobbegong-headless.service` after later changes.

```sh
systemctl --user enable --now wobbegong-headless.service
```

Automatic relay connections are off by default. To reconnect to saved relays
after unlock with additional discovery turned off, add this line to the
same `headless.env` file and restart the service.

```ini
WBG_HEADLESS_OFFLINE_FLAG=--no-relay-discovery
```

Use an empty value to enable both saved reconnection and discovery, or
`WBG_HEADLESS_OFFLINE_FLAG=--offline` for manual connections.
Use the relay dialog or `wbg peers connect` to save a relay first. The vault
still starts locked. By default the ordinary package permits only loopback
relay connections (`127.0.0.1`). To connect to explicitly pinned remote relays
across hosts, pass `--allow-pinned-remote-relays` to `wobbegong` or `wbgd` and
supply each remote relay with its operator key pin (`HOST:PORT#KEY`). Unpinned
non-loopback relay addresses are rejected, and the local browser UI and owner
IPC remain bound strictly to `127.0.0.1`.

Third-party dependency copyright notices and license texts for this build are
included in `THIRD_PARTY_NOTICES.txt`.

To keep the service running after logout and start it at boot, enable
lingering for your Linux user if the host allows it.

```sh
loginctl enable-linger "$(id -un)"
```

Before switching to the desktop or removing just the program files,
stop the service and disable automatic startup.

```sh
systemctl --user disable --now wobbegong-headless.service
```

## Change the install path or uninstall

To install into a different program directory, set `WBG_INSTALL_PREFIX` to an
absolute path when running `./install.sh`. Use that directory in the commands
above and set the same `WBG_INSTALL_PREFIX` for removal.

To remove the program files, stop the app. From the extracted archive directory,
run this command with Python 3 installed.

```sh
./install.sh --uninstall
```

The command removes the program directory and keeps your account vault.
If there are extra files in the program directory, the command refuses.

To stop, disable, and remove an archive-installed systemd user service
along with its program files, run this from the extracted archive:

```sh
./install.sh --uninstall-service
```

The command keeps the vault, the saved vault selection, and your settings.
It checks the default program directory and the installed service. A
customized unit, drop-ins, or a service from another location requires
separate removal. If systemd cannot reload after the unit is removed, the
installer tries to restore the disabled unit file so you can retry.

New vaults default to `wobbegong-secure` under `$XDG_DATA_HOME` or `~/.local/share`.
The launcher also checks the earlier `wobbegong` directory.
Device recovery is unavailable in this test build.
