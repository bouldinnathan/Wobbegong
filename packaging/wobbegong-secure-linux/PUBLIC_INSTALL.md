# Wobbegong on Linux

Choose [desktop](https://github.com/bouldinnathan/Wobbegong#readme),
[headless](https://github.com/bouldinnathan/Wobbegong#headless-client) or
[router](https://github.com/bouldinnathan/Wobbegong#router) on the install
page. Each command downloads the installer and checks its digest before
running it. Run only the command for your role. If it stops, see
[Fix missing tools](#fix-missing-tools).

This guide covers [Linux v0.1.8](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.8),
package **`0.1.8-1`**, for x86-64 Ubuntu 24.04 and 26.04, Debian 13,
Arch Linux and Manjaro. The earlier `0.1.4-1` and `0.1.4-2` packages were
private candidates. The v0.1.3 installer does not recognize Ubuntu 26.04.

## Update only Wobbegong

**Upgrading from v0.1.7 with APT or pacman?** Run this as your regular
user, confirm in the terminal and reopen Wobbegong after it succeeds.

```sh
wbg updates install
```

**On v0.1.8**, the local Linux desktop checks for a signed update on
GitHub after the first unlock of each launch. If a newer version is
available, choose **Yes** to start the update or see the manual steps.
**No** skips the prompt for this launch. Offline launches and remotely
paired browsers skip the automatic check. See [development update modes](#development-update-modes)
for changes in the v0.1.9 source.

**To check manually on v0.1.7 or later**, open the Settings gear, select
**Update** beside the close button and choose **Check for updates**.
If asked, choose how Wobbegong was installed on the host.

- **Installed desktop** — Choose **Update Wobbegong** when offered and
  confirm in the local terminal. Enter your administrator password there
  if asked. Wait for success before restarting.
- **Paired browser** — Use **Show command** to review it, then **Copy update
  command**. Paste it in a terminal on the computer that runs Wobbegong.
- **Stable portable app in the default folder** — Copy the command, quit
  the app and run it on the same computer. For custom paths or previews,
  see [signed portable channels](#signed-portable-channels).

**Upgrading from v0.1.6?** Choose **Account and Vault → Update → Update
Wobbegong only**. Confirm in the terminal and reopen the app after success.

**Upgrading from 0.1.5-1?** The Update button appears after this first
upgrade. For APT or pacman, run the command below as your regular user,
then reopen the desktop or [restart your service](#updates). For a
[portable desktop](#portable-desktop), use the portable command instead.

The APT or pacman command refreshes only the signed Wobbegong repository
and updates only the `wobbegong` package. It leaves your role and schedule
unchanged. It won't open a vault or start or restart the desktop, headless
client or router.

```sh
(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Install $tool first, then retry." >&2; exit 1; }; done; wbg_install=$(mktemp) && trap 'rm -f "$wbg_install"' EXIT && curl --proto '=https' --tlsv1.2 -fsSL https://github.com/bouldinnathan/Wobbegong/releases/download/v0.1.8/install-linux.sh -o "$wbg_install" && printf "%s  %s\n" ea5ef59f4d529a2ec6ef1b7287ea1071b48e8745b68582197108371aeba83c25 "$wbg_install" | sha256sum -c - && sh "$wbg_install" --update-only)
```

If the checksum fails, copy the entire current command and never bypass
verification. If a system dependency needs an upgrade, the limited operation
stops. Update the operating system separately and retry.

To change the v0.1.8 command, edit the final `--update-only` before the closing `)`.

| Goal | Use these final arguments |
| --- | --- |
| Update once without prompts, with existing `sudo -n` access | `--update-only --unattended` |
| Update now and enable daily Wobbegong-only updates | `--update-only --auto-updates` |
| Update now and disable Wobbegong scheduling | `--update-only --manual-updates` |
| Install and set up a role | `--desktop --wobbegong-only`, `--headless --wobbegong-only` or `--router --wobbegong-only` |
| Reinstall missing or damaged package files | `--repair --wobbegong-only` |

Role setup keeps its normal launch and service behavior. On Arch and
Manjaro, the system upgrade prompt applies to **this transaction**.
Press **Enter** or type `n`, `no` or `w` to proceed with only Wobbegong,
`y` to upgrade the entire system or `q` to cancel. Portable and offline
commands stay the same.

At the separate scheduling prompt, **Enter** keeps the current schedule,
even if it upgrades the whole system. After choosing Wobbegong only, type
`y` there to switch to daily Wobbegong-only updates. You can also use
`--update-only --auto-updates` to enable this schedule.
The system timer `wobbegong-only-updates.timer` runs around 04:00 local time.
If the computer was off, the v0.1.8 timer catches up once after boot.
Use `--update-only --auto-updates` with the current installer to upgrade
an older timer.
On both package managers it replaces the previous Wobbegong update
policy, including Wobbegong's full-system Arch timer if enabled.
Independent system timers can still update other software and Wobbegong.
Check the schedule with `wbg updates` on v0.1.8. To inspect the timer and
last run directly, use
`systemctl status wobbegong-only-updates.timer wobbegong-only-updates.service`.
After updating, [restart when ready](#updates).

### Development update modes

These options require the **v0.1.9 development** Linux package and
installer. The v0.1.8 download commands on this page still use the daily
timer and do not accept `--ask-updates`.

Setup, unattended installs, `--update-only` and direct APT or pacman
package upgrades switch managed installations to **Automatic** without
asking a scheduling question. This includes previously disabled timers,
Ask first and Manual. The one-time Arch or Manjaro system upgrade question
is separate. Scheduled updates never request a full system upgrade.
An old installation with no updater needs to receive the package once
through a system update or the new installer.

For an installed APT or pacman package, choose **one** row. Run the
command as your regular user, confirm in the terminal and authorize
`sudo`. Each command installs any available Wobbegong update now and then
sets the policy for the computer. The last column is for the matching
development installer.

| Mode | Command | Installer arguments |
| --- | --- | --- |
| Automatic | `wbg updates automatic` | `--update-only --auto-updates` |
| Ask first | `wbg updates ask` | `--update-only --ask-updates` |
| Manual | `wbg updates manual` | `--update-only --manual-updates` |

- **Automatic** uses the systemd timer `wobbegong-only-updates.timer`
  every quarter hour, even with the desktop closed. It catches up once
  after a missed run. Only Wobbegong is updated. If a system dependency
  needs upgrading, update the operating system separately.
- **Ask first** checks for a signed notice after unlock and every 15 minutes
  while the local desktop is visible. A headless client or router with no
  open desktop cannot show a prompt.
- **Manual** waits for **Settings → Update → Check for updates** or a
  command. An ordinary `wbg updates install` switches back to Automatic.

Check the selected mode and actual timer status with `wbg updates`.
Automatic updates run without a desktop prompt, terminal or administrator
password. An explicit Ask first or Manual choice lasts until the next
ordinary installation or upgrade. Wobbegong replaces its own old daily
and full-system policies. Customized units, masks, independent operating
system jobs and unrelated packages are left alone. Repair and offline
transfers preserve the schedule. [Portable desktops](#portable-desktop)
require manual installation.

After a successful upgrade, **Automatic** restarts running native desktops,
headless clients and routers in their systemd user sessions. This includes
the first upgrade from v0.1.8. Old installations with no updater still need
to receive the package once. If the package has been withdrawn or fails its
local checks, Wobbegong keeps the running copy open. A check with no package
change leaves the current app running. Closed apps and stopped services stay off.

The restart does not wait for an idle moment. **Unlock the vault again
with your passphrase.** Calls end, transfers may need retrying, and unsent
drafts in the old window can be lost. Saved messages and the encrypted vault
stay on disk. Router forwarding pauses briefly. A shared browser can leave
an old tab open. Close it and use the new window or pair again. If the user
session was unavailable, reopen the app or [restart the service](#schedule-one-restart).

## Save the installer for optional commands

The one-line commands on the install page need no checkout. For repair,
portable setup and update notices, save the v0.1.8 installer as your
regular user. This step only downloads and checks the script. It leaves an
existing folder alone.

```sh
(
  mkdir -m 700 "$HOME/wbg-install-0.1.8" &&
  cd "$HOME/wbg-install-0.1.8" &&
  curl --proto '=https' --tlsv1.2 -fsSL https://github.com/bouldinnathan/Wobbegong/releases/download/v0.1.8/install-linux.sh -o installer.tmp &&
  printf '%s  %s\n' ea5ef59f4d529a2ec6ef1b7287ea1071b48e8745b68582197108371aeba83c25 installer.tmp | sha256sum -c - &&
  mv installer.tmp install-linux.sh
)
```

Continue only after `installer.tmp: OK` and a successful rename. If the
download fails, keep the old folder aside and retry in a fresh folder
with the same name. Never run `installer.tmp`. If you
already installed your role, skip this table. Otherwise choose one role.

| Role | Command |
| --- | --- |
| Desktop | `sh "$HOME/wbg-install-0.1.8/install-linux.sh" --desktop` |
| Headless | `sh "$HOME/wbg-install-0.1.8/install-linux.sh" --headless` |
| Router | `sh "$HOME/wbg-install-0.1.8/install-linux.sh" --router` |

These commands install the signed stable package. If Firefox Snap opens
without connecting, keep Wobbegong running and use
[manual pairing](#manual-browser-pairing).

## What starts for each role

The APT and pacman packages include the same three launchers. Installing
the package alone does not enable either service.

| Role | Default behavior |
| --- | --- |
| Desktop | Run `wobbegong` or open the app from the menu. Both reconnect to approved routers after unlock. Use `wobbegong --choose-vault` to open an existing vault. Run `wobbegong --offline` or choose **Open offline** to skip discovery and reconnection for this launch. |
| Headless | `wobbegong-headless.service` uses the same pinned relay policy with `--no-open` and a loopback browser interface on port **28421**. The optional files `~/.config/wobbegong/headless-vault.path` and `~/.config/wobbegong/headless.env` select the vault and override service defaults respectively. |
| Router | `wobbegong-router.service` runs `/usr/bin/wbgd --managed-router --relay --allow-pinned-remote-relays` with the address and upstream in `~/.config/wobbegong/router.env`. It needs no account. The defaults are **64 MiB** for media and **24 hours** for new copies. Message queues have separate limits. |

If you set `XDG_CONFIG_HOME`, use that directory in place of `~/.config`.
The desktop and headless client honor saved mesh preferences. A nearby
router suggestion still needs your approval.

## Unattended setup

Run the [saved installer](#save-the-installer-for-optional-commands) as your login user.
Package setup requires existing authorization for `sudo -n`. Router and
headless services also need a running systemd user session. Never pipe
answers or supply passwords, passphrases or pairing codes to the installer.

```sh
sh "$HOME/wbg-install-0.1.8/install-linux.sh" --router --unattended --wobbegong-only
```

Choose exactly one role. A new `--router` starts independently on the
recommended private address, or waits in standby if none is available.
Reruns keep saved settings. Replace `--router` with `--headless` to start
the service and print its local URL without creating an account or printing
a secret. [Pair it separately](#pair-a-headless-client). Use `--desktop`
for a menu launcher without opening the app. Run `--repair` separately.

On Arch and Manjaro, unattended setup requires either `--wobbegong-only`
or `--accept-system-upgrade`. Both let pacman trust Wobbegong’s publisher
key system-wide. Only the latter upgrades the entire host with `--noconfirm`.
On all supported systems, update preferences stay unchanged unless you
add `--manual-updates` or `--auto-updates`.

Setup refuses to change a customized or linked Wobbegong update file.
To keep your policy, omit both update
flags or press Enter at the interactive update prompt. You can also run
`--repair` without changing that policy.

Setup refuses a masked service. It preserves an enabled service that you
stopped, or a disabled one with saved router or headless configuration.
Both units come with the package. Selecting a role without saved settings
can enable it for the first time. A busy default router port stops setup.
Use interactive setup to select another port.

## Portable desktop

Run the [saved installer](#save-the-installer-for-optional-commands) as your
regular user. You need x86-64 Linux with glibc 2.39 or later, libgcc, curl,
flock, gpg, zstd and Python 3.9 or later. Choose a private directory under a
trusted parent on a local filesystem that allows executable files.

The installer puts the files in `$HOME/Wobbegong-portable` by default.
The command after `&&` opens the app.

```sh
sh "$HOME/wbg-install-0.1.8/install-linux.sh" --portable 0.1.8-1 && "$HOME/Wobbegong-portable/current/start"
```

To reopen, run `"$HOME/Wobbegong-portable/current/start"`. To use a different
location, pass its absolute directory path after the version at installation
and replace `$HOME/Wobbegong-portable` in every command.

To pair manually, start with `"$HOME/Wobbegong-portable/current/start" --no-open`.
Leave it running and use a second terminal to get the local URL and a
one-time code. Open the URL on this computer and enter the code privately.

```sh
"$HOME/Wobbegong-portable/current/wbg" --data-dir "$HOME/Wobbegong-portable/data" ui url
"$HOME/Wobbegong-portable/current/wbg" --data-dir "$HOME/Wobbegong-portable/data" ui access-code
```

**Keep `data/` private and intact.** It holds this vault and device identity.
Never clone it to run another client. A fallback browser may leave history
or settings on the host. The stable portable app in the default folder
checks for updates after unlock. Installation is manual. Quit the app and
rerun the installer with a newer approved exact version and the same
directory. Choose the version from a trusted release announcement. The
installer checks the publisher signature, package version and platform.
It also starts the signed desktop offline with a blank temporary profile,
checks local control access and loads the browser connection page. This
step leaves your real vault closed. If the check fails, the installer
keeps your existing version active. Reopen it with `current/start`.
If a problem appears after the switch, close the app, keep `data/`
intact and use a corrected, newer signed release. Older programs might
misread a vault changed by the new release.

The installer refuses downgrades and a switch while the launcher is running. The
previous program directory stays on disk. Launch only through
`current/start`. System services and package update settings stay unchanged.

### Signed portable channels

For the latest signed stable version, close the app and run the following
to install or update the portable desktop.

```sh
sh "$HOME/wbg-install-0.1.8/install-linux.sh" --portable stable
```

The command checks a time-limited index against the trusted release key,
then checks the package signature, size, digest and version before starting
the installation. An unavailable, expired or inconsistent index stops the
update. Check the system clock and try again when the publisher has a
current index. You can still use your installed version. Reopen it with
`"$HOME/Wobbegong-portable/current/start"`.

**Preview is a separate test installation.** Only use it if a preview
has been announced and you have verified the preview publisher's entire
40-character uppercase OpenPGP
fingerprint through a separate trusted channel. That publisher can supply
programs that run with your user permissions. Use a separate login or a
disposable machine to isolate untrusted software.

```sh
printf 'Verified preview publisher fingerprint? ' && read -r signer && sh "$HOME/wbg-install-0.1.8/install-linux.sh" --portable-preview "$signer"
```

Start preview with `"$HOME/Wobbegong-preview/current/start"` and create
a separate test account. Never copy your stable vault into preview. A
different preview signer requires another directory. Preview cannot update
a stable installation or use the stable offline transfer. Neither channel
enables a background update service.

### Check a portable update notice

You can leave the portable desktop open during this check.

```sh
sh "$HOME/wbg-install-0.1.8/install-linux.sh" --check-portable stable
```

For a preview installation, use its independently verified publisher.

```sh
printf 'Verified preview publisher fingerprint? ' && read -r signer && sh "$HOME/wbg-install-0.1.8/install-linux.sh" --check-portable-preview "$signer"
```

For a custom installation, append the absolute directory containing
`current`. The command fetches the publisher key, index and index signature.
It compares the selected version in the launcher link with the signed
notice and saves any new pause. It leaves the program and vault alone.
It cannot verify the contents of the installed files.

| Exit code | Meaning |
| --- | --- |
| 0 | The selected version matches or exceeds the signed offer. |
| 1 | The check failed. Check the folder, connection, clock and publisher. |
| 2 | A newer signed version is available. Close the app before updating. |
| 3 | A pause affects the installed version or blocks the offer. Read the warning even if a newer revision is available. |

### If portable updates are paused

When you see **Portable updates paused**, keep your data and check the
publisher's advisory before reopening an affected version. Install the
newer signed revision when it is available. The installer leaves the
current program in place and does not shut it down.

The installer remembers the highest paused revision per
channel and signing key in `${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-installer`.
The next corrected offer also warns you if you missed the pause and
your installed version is affected. Once this login has seen either
notice, exact-version and offline portable updates also refuse withdrawn
revisions. The notice itself expires after 30 days. The saved restriction
remains in effect.

Portable installations made with this installer also check this record when you run
`current/start` or `current/start --no-open`. The check runs offline
and uses Python 3.9 or later. It applies only to the installed channel
and publisher. If the installer is still working, wait and try again.
Keep the private installer state directory with its original ownership
and permissions when moving the installation. If it is missing or the
record is damaged, restore it from a trusted current backup before
starting. A stable pause does not block a separate preview installation.
Earlier launchers and direct executable launches skip this check.

Exact-version and offline commands do not fetch new notices. A different
login, an older installer, a restored home directory or a stale mirror may
miss a pause. APT and pacman have separate update paths.

### Offline portable update

Use the same [verified installer](#save-the-installer-for-optional-commands)
on both computers. The destination needs an existing portable installation
and the tools above except curl.
Choose a **newer** package version from a trusted release announcement.
Enter the full package version, including its final revision number. The
current public version is `0.1.8-1`. If you already have that version,
wait for a newer approved release.

On a connected Linux machine, use a new folder.

```sh
printf 'Approved package version? ' && read -r version && sh "$HOME/wbg-install-0.1.8/install-linux.sh" --prepare-portable "$version" "$HOME/wbg-portable-transfer"
```

Copy the folder to the other computer's home directory. It contains the
package, its detached signature and the public key. Quit the portable app.
On the offline machine, run its own trusted installer with the same version.
For a custom location append your installation's absolute path.

```sh
printf 'Approved package version? ' && read -r version && sh "$HOME/wbg-install-0.1.8/install-linux.sh" --portable-offline "$version" "$HOME/wbg-portable-transfer"
```

The installer checks the signer against its built-in fingerprint, verifies
the exact version and compatibility, then switches `current`. A disconnected
computer cannot check for later fixes or key revocations. If an update
stops before the switch, repeat it. The installer preserves any inactive
directory for that version under `interrupted-…/` and uses freshly verified
files. Reopen with `"$HOME/Wobbegong-portable/current/start"`.

## Open the desktop app

Run `wobbegong` or open Wobbegong from the application menu. Both reconnect
to approved routers after unlock unless you saved an offline preference.
Accept the suggested name or enter your own and choose a vault passphrase.
Keep your vault and passphrase safe.
Chrome, Chromium, Brave and Firefox can open the desktop window. You do not
need Thunderbird, Signal or any specific browser. Reopen the app from the menu
after a package upgrade.

All three desktop menu actions
run the [local package check](#check-before-a-service-starts) before
opening a vault. Interactive setup uses the same launcher when the
installed package includes it. If the menu opens no window, run
`/usr/bin/wbg desktop` in a terminal to see why. For a withdrawn
revision, install a corrected signed package before trying again.

The direct `wobbegong` command skips the menu’s local package check.
It still verifies saved router keys. A user archive or
[portable desktop](#portable-desktop) runs separately from the APT or
pacman installation and does not use its startup check.

### Check which vault will open

If you use several accounts, check the folder before you unlock one.
For a profile named `work`, run this in a private terminal.

```sh
wbg --profile work vault list --selected
```

If the folder looks right and the vault is
**found**, open it with the normal package and router checks.

```sh
wbg --profile work desktop
```

A typo stops the launch. To make a separate account, use a new profile
name and explicitly request **New account**.

```sh
wbg --profile work desktop --new
```

Run this only for first setup. Next time omit `--new`. Both commands
accept `--offline` to skip network connections for that launch. Your
usual desktop choice stays unchanged. If you interrupt setup, check
the selected folder again. Keep any files there. If you never created an
account and the folder contains partial files, choose a new unused name.

Named launches use a fresh local browser port, a separate Chromium
profile per vault or a private Firefox window. You may need to set
browser preferences again. If neither browser opens, use a separate
browser profile and the local address shown in the terminal. For
manual pairing, include `--profile work` before `ui`.

On older builds, `wobbegong --profile work` can open an existing
profile or offer signup when the vault is missing. Check the folder
first. This direct launcher bypasses the package startup check.

Each vault holds one account. To start a separate one, choose an unused
profile name, check that its folder is empty, then open that profile.
On **New account**, keep the suggested name or change it, enter a
passphrase and choose **Create account**. Save the passphrase privately.
The router field is optional.

The app shows only the address when you paste a complete
router invitation. **Change port** keeps the key. Editing the host
requires its own invitation or an explicit switch to **Use a host**.
If you switch to **Existing vault** or edit your name or passphrase
during a router check, submit the form again when ready. Leaving the
form cannot cancel account creation once the host has received it.

Choose only one vault option.
Use `--profile work` for a named profile, `--data-dir "/path/to/vault"`
for a specific folder or `wbg --service-vault status` for an explicitly
selected service vault. Put the option before the command. Repeating
or combining these choices stops the command. To send message text
that looks like a vault option, pass it explicitly with `--body`.

### Manual browser pairing

If the window never opens or asks for a code, leave Wobbegong running.
Open a private terminal as the same Linux user. Keep the same vault options
before `ui` in both commands. For a headless service with an explicitly
selected vault, put `--service-vault` before `ui`.

```sh
/usr/bin/wbg ui url
/usr/bin/wbg ui access-code
```

Open the local address from the first command. Enter the second command's
one-time code only on that page within five minutes. Allow browser session
storage. A new tab may need a fresh code. For remote access, tunnel the
loopback port over SSH. Never forward the browser interface publicly.

If a code expires, run the access-code command again. The
pairing page returns keyboard focus to the empty field and describes the
error there. If the browser limit is reached, disconnect an unused browser
first. Run `wbg ui sessions` on the host to check the list. Use the same
vault options as above.

The pairing page uses your browser's preferred supported
language, English or Spanish. Other languages fall back to English.
Instructions, errors and the opening page use text built into Wobbegong.
The commands and one-time code work the same way in both languages.
The main app still opens in English.

Video range playback requires service workers. Keep the original browser
account vault and passphrase. Another device cannot reset them.

### Check before locking your last open vault

Open **Settings → Account → Check
passphrase**. The field clears after each attempt. You can also run the
following command as the user running Wobbegong. Type the passphrase
at the hidden prompt.

```sh
wbg account check-passphrase
```

If the check fails, keep your last working session open while you find
the correct passphrase. Avoid restarting, updating or locking the app.
The check only verifies the open vault. You still need its original files
to reopen the same account, and a paired browser cannot replace them.

### Make a stopped chat snapshot

You can save a verified copy of the
encrypted chat database, its salt and [selected client settings](#compare-saved-client-settings).
Use **encrypted storage you control**. The database includes account
keys and message history. Some settings, including router addresses,
are readable without the vault passphrase. A snapshot can retain messages
you delete later. It excludes the attachment store, the node key, browser
sessions and temporary IPC credentials.

1. [Check the passphrase](#check-before-locking-your-last-open-vault)
   while your account is open. Find the original folder with `wbg vault list`.
2. Close Wobbegong. If that vault runs as a headless service, stop it with
   `systemctl --user stop wobbegong-headless.service`.
3. Enter the original folder and a **new** destination, such as
   `/media/secure/backups/chat-01`. Its parent must already exist, belong
   to you and prevent other users from writing there. Use a Linux filesystem
   with private permissions, locking and atomic directory renames. Do not
   use links or save inside the original vault.

```sh
printf 'Original vault folder: ' && IFS= read -r original && [ -n "$original" ] &&
  printf 'New snapshot folder: ' && IFS= read -r backup && [ -n "$backup" ] &&
  wbg vault snapshot "$original" "$backup"
```

Enter the passphrase at the hidden prompt. The command checks the original,
copies the files privately and compares the result before publishing it
under the requested name. It refuses to replace an existing destination.
If interrupted, a hidden `.wbg-incomplete-*` folder can contain private
data. Protect it as you would the original. Use a new name for a fresh copy.

Keep the original and its passphrase. You can [verify the snapshot](#check-a-stopped-vault-backup)
later. Its `snapshot.salt` and private `daemon.lock` are intentional.
The Linux folder picker and `wbg vault list` recognize an unverified
**snapshot** by its files. This label alone cannot confirm that the
backup is intact. Incomplete copies may still appear as **invalid**.
Keep the original and never rename backup files to launch them.
A snapshot cannot enroll another device, prove freshness without the
original or safely roll a live account back. There is no restore command.

### Check a stopped vault backup

First [check your passphrase](#check-before-locking-your-last-open-vault)
while your last working session is open. Use `wbg vault list` to find the
profile. **Found** only means the basic files look present.

To check which account the backup belongs to, open **Inspector → Security
→ Account identity and public key** on the original client. Click
**Account ID** to copy the full ID. Keep it privately for the check.
Taking the ID from the backup itself would miss a mix-up.

For a [chat snapshot](#make-a-stopped-chat-snapshot), use the folder as
created. For a full manual copy including local media, close Wobbegong
and stop the headless service for that vault before copying it. Keep
the whole profile together on encrypted storage. Include
`vault.db`, `vault.salt` and the original private `daemon.lock`. Preserve
ownership and permissions. Exclude temporary IPC credentials such as
`daemon-ipc.json`. Keep the original safe.

Run this as the account owner. Enter the **backup folder** itself, such
as `/media/secure/backup/wobbegong`. Choose a path without symbolic links.
At the two hidden prompts, paste
the original account ID, then enter the passphrase used when the backup
was made. Neither belongs on the command line.

```sh
printf 'Backup folder: ' && IFS= read -r backup && [ -n "$backup" ] && wbg vault verify "$backup" --match-account
```

Every check verifies database integrity and confirms that the saved
chat identity produces the account ID recorded in the database. Unlock
also checks this before starting a session. Keep all copies if the
identity is unreadable, unsupported or inconsistent.

If you have no independent record of the ID, omit `--match-account`.
Any intact account using that passphrase could then pass. If the ID you
enter differs, keep both copies and check which profile you backed up.
The check does not establish ownership of a device or test every contact
and session.

The check reads the encrypted database without opening a live session.
It leaves the backup untouched and keeps your usual vault selected.
It cannot confirm that a backup is current or recover a lost device.
Never start a second live copy of a profile.
If a journal is present, keep it with the backup and make a new copy after
a clean shutdown of the original. Never delete the journal to force a pass.

### Compare a backup with the original vault

An older copy can pass the account check and still contain deleted
messages. If you have the trusted original, stop Wobbegong on both
copies, including any headless service. Keep the original stopped from
the time you make the backup through the comparison. Use two separate
folders owned by your Linux login, without symbolic or hard links.

```sh
(
  printf 'Original vault folder: ' && IFS= read -r original && [ -n "$original" ] &&
  printf 'Backup folder: ' && IFS= read -r backup && [ -n "$backup" ] &&
  wbg vault verify "$backup" --compare-current "$original" --match-account
)
```

Enter the original account ID and the backup passphrase at the hidden
prompts. The command verifies the backup and compares the
encrypted database and salt byte for byte. For a chat snapshot it compares
`snapshot.salt` with the original `vault.salt`. It leaves both
folders untouched and does not change which vault opens next.

- **Match** means those two files are identical to the original you
  chose. It cannot establish that you supplied the latest original.
- **Different** means keep both copies and check which folder you used.
  The command cannot tell which is newer. If you used the original after
  copying it, even opening it may have changed the database.
- **Unable to verify** means check the ownership, locks, permissions and
  any pending journals. Keep the original and make a fresh stopped copy
  once the problem is resolved.

To check a full backup's saved DM files too, add `--local-dm-media`. This
checks the files referenced by the backup separately. Never run both
copies as independent clients.

### Compare saved client settings

If the original vault stayed offline or blocked a router, check the
settings too. A copy can have all your messages and still be missing
those preferences. Leave both clients stopped and run this command.

```sh
(
  printf 'Original vault folder: ' && IFS= read -r original && [ -n "$original" ] &&
  printf 'Backup folder: ' && IFS= read -r backup && [ -n "$backup" ] &&
  wbg vault verify "$backup" --compare-current "$original" --client-settings --match-account
)
```

The CLI compares the presence and exact bytes of the client
role, network mode, home server, saved and blocked routers, media upload
restrictions, media limits, mesh access rules and both private router
lists with their publisher keys and last accepted issue records.
It prints no setting values. A difference
can mean a missing file or a change as small as a space. Keep both folders
and check the trusted original before making a new copy.

Matching files do not prove the rules are valid or the router lists are
current. The check skips the private network identity (`hop.key`), browser
preferences, temporary credentials and device enrollment. It never copies
settings or starts a second client.

### Check saved DM files in a backup

The database check alone skips attachments. To include files saved on
this device, keep `blocks/blocks.db` with the stopped profile and use
the backup folder again. Choose the directory directly, without links.

```sh
printf 'Backup folder: ' && IFS= read -r backup && [ -n "$backup" ] && wbg vault verify "$backup" --match-account --local-dm-media
```

The check uses the DM references and permissions recorded in the backup.
It authenticates local file parts and checks the whole file without
contacting routers, writing decrypted files or printing names or keys.
Two messages pointing to the same file count as two references and one
file. Deleted messages, removed contacts, Spaces and hosted copies are
outside this check. If there are no eligible references the media store
is left unopened.

| Result | What to do |
| --- | --- |
| Verified | These files were readable in this copy. Keep the original until you have a recovery plan. |
| Absent | The file may never have been saved locally. While you still have access, use **Keep offline** in the original client, then make a fresh stopped backup. |
| Damaged or incomplete | Keep all copies. Check another backup or an authorized source for a readable copy. |
| Skipped or truncated | The scan covered at most 4,096 recent references and checked at most 256 MiB of encrypted file data. Remaining files are unverified. |

Exit status `0` means the requested checks completed without a reported
gap. Status `1` means at least one file was unavailable, damaged or skipped,
or the reference list was truncated. Status `2` means the check could
not finish. Incompatible stores, conflicting references and files
over 64 MiB including encryption tags can prevent the scan from finishing.

### Change a vault passphrase

[Check the current passphrase](#check-before-locking-your-last-open-vault)
before closing the desktop or stopping the headless service. Leave room for
an encrypted copy of `vault.db` and its temporary journal. Use the same
Linux user and vault selection as usual. For the default desktop vault run

```sh
wbg account change-passphrase
```

For a named profile put `--profile NAME` before `account`. For a headless
service with an explicitly selected vault use `--service-vault` there.
The terminal hides the current passphrase and both entries of the new one.
Pipes and command-line passwords are disabled for this operation.
Restart Wobbegong and unlock with the new passphrase.

The command checks the encrypted copy before it replaces the database.
Keep both passphrases until the vault reopens. After a crash, reopen and
close the original app normally if it needs to recover a pending journal.
Never manually remove a vault journal. Old backups still need their old
passphrases. This changes the lock on one local vault. It cannot reset a
forgotten passphrase, protect an already stolen copy or replace account
keys known to someone else.

## Pair a headless client

The original v0.1.0 installer and README told everyone to use
`--service-vault`. A fresh install uses the default vault. Adding that
flag can produce “no vault was explicitly selected for the Linux user
service”. You do not need to create another account or move any files.

Sign in as the Linux user who runs the service. This block checks for the
same selection file as the current installer. It prints the local browser
address and issues one code for the running service.

```sh
(
  set --
  if [ -e "${XDG_CONFIG_HOME:-$HOME/.config}/wobbegong/headless-vault.path" ]; then
    set -- --service-vault
  fi
  /usr/bin/wbg "$@" ui url && /usr/bin/wbg "$@" ui access-code
)
```

If the service cannot open the selected vault, reconnect its drive and
check `systemctl --user status wobbegong-headless.service` before retrying.
Keep the selection file intact. A browser code pairs the browser. Your
vault passphrase unlocks the account after each restart.

On another computer, use the [SSH tunnel instructions](https://github.com/bouldinnathan/Wobbegong#headless-client).
The default browser port is **28421**. If `ui url` prints another port,
use that number for the **last** port in the SSH command. Leave the browser
address on your workstation at `http://127.0.0.1:28421/`. Keep both ends
on loopback. A router runs independently and needs no browser code.

## Switch to a replacement browser

You can disconnect an old browser while checking
that its replacement is connected to the same unlocked vault. Keep both
windows open. Pair the new browser and check that you can read your history.
Find the **Browser session** ID in **Settings → Account** in each window.

Run this on the original host as the Linux user running Wobbegong. If you
selected a service vault, add `--service-vault` after `wbg` in both commands.

```sh
(
  wbg ui sessions &&
  printf 'Old browser session ID to disconnect: ' && read -r old_id &&
  printf 'New browser session ID to keep: ' && read -r new_id &&
  wbg ui handoff "$old_id" --keep "$new_id"
)
```

`wbg ui sessions` shows each browser's ID, pairing
age and access. Look for `"live": true` on the new ID before switching.
That browser is receiving updates for the current vault session. This
cannot identify the person using it.

- `"live": false` can mean a closed tab or a lost connection. Check
  `vault_access` before assuming access has ended. If it is true, the
  browser can read the vault again with its existing credentials.
- When `vault_unlocked` is false, every browser shows
  `"vault_access": false`. Locking does not revoke a pairing. Revoke any
  untrusted browser even if it shows no current access.
- `manual_codes_pending` and `desktop_codes_pending` count unexpired,
  unused pairing and desktop launch codes. After revoking all access,
  check that both counts are zero and the session list is empty.

If either ID is missing, both are the same or the new browser has no active
connection to the unlocked vault, the host leaves the old session alone.
If the command loses its connection, check `wbg ui sessions` before retrying.
The host checks access at the time of the switch. The replacement still
depends on this host and its vault. It cannot recover a lost host.

### Keep one trusted browser connected

You can disconnect every other paired
browser at once. If you have no trusted browser or suspect compromise,
use [lockdown](#if-a-paired-browser-is-lost-or-untrusted) instead.

1. Keep the trusted browser open and the vault unlocked. Read its **Browser
   session** ID in **Settings → Account**.
2. On the original host, run `wbg ui sessions` as the Linux user running
   Wobbegong. Use the same vault options throughout, including
   `--service-vault` after `wbg` for an explicitly selected service vault.
   Confirm the exact ID shows `"live": true`.
3. Replace `ID` in `wbg ui revoke-others --keep ID` with that browser’s ID.
   This immediately disconnects all other sessions and cancels unused
   manual pairing and desktop launch codes. **There is no undo.** Check
   the printed counts and run `wbg ui sessions` again to verify only the
   trusted ID remains.

A malformed, stale or disconnected ID leaves all sessions and codes
unchanged. This command keeps the vault unlocked and does not revoke
devices or account keys.

## If a paired browser is lost or untrusted

Use a trusted terminal on the host as the Linux user running Wobbegong.
For a headless service with an explicitly selected vault, add
`--service-vault` after `wbg` in every command, as in
`wbg --service-vault ui sessions`.

If safe, [check your passphrase](#check-before-locking-your-last-open-vault)
before locking your last open vault. Choose the action that fits your situation.

- **Disconnect one browser.** Find its ID with `wbg ui sessions` and replace
  `ID` in `wbg ui revoke-session ID`. Other sessions and unused pairing codes
  keep working. Check the list again. Revocation removes the ID entirely.
- **Disconnect every browser.** If you cannot identify the browser or a code
  may have leaked, `wbg ui revoke-access` ends all sessions and cancels unused
  codes. The vault keeps its current lock state. The command reports
  how many sessions and codes were revoked. If the host cannot report
  counts or the command cannot confirm success, run `wbg ui sessions`
  for the same vault and check for remaining sessions and unused codes.
- **Disconnect everyone and lock this vault.** The owner-only `wbg ui lockdown` revokes every session and
  pending manual and desktop pairing code, then locks the vault. Check the
  revocation counts and lock confirmation. On older builds, run
  `wbg ui revoke-access` followed by `wbg account lock` and check both results.

To reconnect after lockdown, generate a fresh code on the host with
`wbg ui access-code`, pair a trusted browser and enter the vault passphrase.

### Replace a lost browser on the original host

Use this option if you have the original vault and can pair a trusted
replacement now. Check your passphrase
before you disconnect your last working browser. Run these commands privately
as the vault owner. Keep the same vault options on both commands.

```sh
wbg ui url
wbg ui replace-browser --revoke-all
```

The second command disconnects every browser, cancels unused codes and locks
the selected vault. Check the counts and lock confirmation. Open the first
command’s address through your usual local connection, enter the new code
once within five minutes and unlock with your passphrase. Even if the owner
reopens the vault elsewhere, the replacement must prove access for itself.
Keep the code out of chat, screenshots and logs. If it expires, repeat the
second command only if you still want to disconnect every browser.

These steps cannot erase copies already taken, rotate account keys or fix
a compromised host. If someone may have used your account, warn trusted
contacts through another channel.

### Warn contacts about suspected account misuse

On a trusted device, choose **Recover access → Someone else may have used
my account → Copy warning**. The warning is available even when locked.
It contains no names, account IDs, keys or conversation text. Send it
privately to each person through another channel they already recognize.
Wobbegong does not send the warning for you.

If you already have a trusted vault open, the guide also shows verified,
unblocked contacts. Mark each person after reaching them. These checkboxes
are a local reminder. Closing the section or guide, or locking the vault,
clears them. The operating system may still keep a copy of the warning
on its clipboard. Use a different trusted device if the host itself may
be compromised.

After securing your vault, you can choose **Draft DM**
beside each verified, unblocked contact. Review the recipient and wording
in the conversation. Choose **Send** yourself. An existing draft or
unfinished send is kept intact. Opening the chat can mark messages read.
If someone else still has access to your account, use another trusted
channel and compare safety codes before relying on a DM.

<a id="check-local-status-in-a-development-build"></a>
## Check local status

Run one command as the user running Wobbegong.

| What to check | Command |
| --- | --- |
| Selected desktop vault or default headless vault | `wbg doctor` |
| Headless service with an explicitly selected vault only | `wbg --service-vault doctor` |
| Managed router | `wbg router doctor` |

The client reports whether desktop pairing is waiting, a browser is paired,
and any paired browser has a live connection to this vault. A closed tab
or a locked vault can leave a browser paired with no live connection.
For a stalled launch, try [manual pairing](#manual-browser-pairing).
No browser is required for command-line use. The check never creates
or displays a pairing code.

The report uses fixed messages for daemon and vault status, connections,
pending delivery and whether there is room for uploads. It suggests local
next steps without changing settings or contacting other computers. It omits
personal labels and identifiers, but can reveal whether a link is up or
messages are pending. It cannot confirm inbound reachability or DM delivery.

## Repair an installed Linux package

Use the [saved v0.1.8 installer](#save-the-installer-for-optional-commands)
as your regular login user. The v0.1.3 installer lacks `--repair`.

```sh
sh "$HOME/wbg-install-0.1.8/install-linux.sh" --repair
```

Use this when package files are missing or damaged. Repair requires an
installed Wobbegong package. It reinstalls the same version or a newer one
from the signed feed. It leaves vaults, router identity, roles and update
choices alone. It cannot recover lost messages, keys or a damaged vault.

On Arch and Manjaro, **Enter**, `n`, `no` or `w` at the upgrade prompt
limits repair to Wobbegong. Use `y` for a full system upgrade or `q` to
cancel. Either repair mode trusts the publisher key system-wide, even if
the transaction later fails. Use [`--repair --wobbegong-only`](#update-only-wobbegong)
to select limited repair in advance.
On Ubuntu and Debian, repair selects
Wobbegong from its own feed and refuses package removals.

**Interrupted Ubuntu or Debian update** — If dpkg reports an incomplete
Wobbegong package, setup, repair and offline updates stop. Leave running
services open. Wait for any APT or dpkg job to finish, then inspect
the local package database with `dpkg --audit`. Resolve the reported
errors with your system administrator before retrying. Avoid deleting
lock files or restarting services while packages are incomplete. If
Wobbegong is absent, use the original install command for your role.

Wait for **Package repair complete**. The installer checks that APT
installed the selected version or that pacman kept or increased the
installed version. It also checks that `/usr/bin/wobbegong`, `/usr/bin/wbg`
and `/usr/bin/wbgd` are nonempty, regular executable files. These checks
do not run the apps or verify every installed byte.

If those checks fail, leave running services open. Check the package with
`dpkg --verify wobbegong` on Ubuntu or Debian, or `pacman -Qkk wobbegong`
on Arch or Manjaro. Resolve package errors and retry repair before
restarting. A completed package transaction keeps the signed feed
configured so you can retry.

The installer does not request a Wobbegong restart. Reopen the desktop
when ready. For a service, run `systemctl --user daemon-reload` and follow
the [restart instructions](#updates) when a brief interruption is acceptable.

### If the vault won't open after an update

Keep the original vault folder intact, including any journal files.
Check that the drive is mounted, has free space and allows your login
account to write to that folder. If the drive is full, free space
elsewhere on the same drive. Wait for any package update to finish.
Then retry unlocking the same vault with the same passphrase.

Wobbegong applies vault schema updates and startup
cleanup together. A failed database transaction can be retried. This
protection covers the encrypted vault database only. It does not repair an
incomplete package installation or bring back previously deleted data.
If opening still fails, stop and keep the complete folder for recovery.
Avoid creating a replacement account, deleting journal files or running
an older version against the vault.

## Fix missing tools

The signed packages support **x86-64** Linux. Check with `uname -m` and
`cat /etc/os-release` if the installer rejects the system. Use a normal
login with permission to run `sudo`. If `sudo` is missing or your account
cannot use it, ask the system administrator to install `sudo` and grant
the required access. Run the installer as your regular user.

If `curl`, `sha256sum`, `mktemp`, `ip`, `flock` or `gpg` is missing,
run the command for your distribution and retry the original installer.
The router uses `ip` to choose its address before installing packages.

**Ubuntu 24.04, Ubuntu 26.04 and Debian 13**

```sh
sudo apt-get update && sudo apt-get install curl ca-certificates coreutils iproute2 util-linux gpg
```

**Arch Linux and Manjaro**

This refreshes packages and upgrades the **entire system**. Review the
transaction before confirming.

```sh
sudo pacman -Syu --needed curl ca-certificates coreutils iproute2 util-linux gnupg
```

- **No graphical session.** Open a terminal from your desktop for
  `--desktop`. For a server reached over SSH, use `--headless` or `--router`.
- **No systemd user session.** Sign in directly as the service user, then
  run `systemctl --user status`. A root shell or `sudo su` often lacks
  that user's session. On a minimal Ubuntu or Debian host with systemd,
  run `sudo apt-get install dbus-user-session libpam-systemd`, sign
  out and sign back in. Arch and Manjaro need systemd and a working user
  bus. Check with `systemctl --user is-active dbus.socket` after signing in.
- **Checksum, certificate or publisher key error.** Stop. Check the system
  clock and network, then copy the whole command again from the official
  install page. Keep the verification steps intact.

## Connect

Enter the relay hostname or IP in **Relay host** during signup or in **Settings → Connections**.
Host-only setup uses TCP **19410**. Enter `host:port` for other ports, including
`host:8080` for older relays. A blank signup field creates a local account.
Compare the fingerprint with the operator before choosing **Trust and connect**.
On first use, anyone able to intercept the connection could offer their own
key. For a known relay you can supply the complete verified `host:port#key`.
Wobbegong remembers accepted keys and reconnects after unlock. If the key
changes, verify it independently before removing the old entry in Mesh.

Compare your contact safety codes separately before exchanging private data.
Enable **Require verified contacts** to block new DMs, attachments and
calls to unverified contacts. For [voice calls in DMs](../../clients/wobbegong-secure/README.md#voice-calls-in-dms),
update both clients to v0.1.8 or later. Choose **Voice call** in the
conversation. Your contact chooses **Answer**. Only microphone access is
needed for voice.
The original v0.1.2 launchers disabled additional relay discovery.

If two contacts have the same display name, the app shows the
selected account’s short ID and verification status during verification,
search, sharing and delivery retries. Check all 60 safety digits with the
person over a separate trusted channel for each new account. A familiar
name or short ID alone cannot establish identity. Some lookalike names
will not trigger the warning.

To skip automatic connections once, quit the app and run
`wobbegong --offline` or choose **Open offline**. Quit and reopen with
`wobbegong` to use a remote relay.
Desktop clients need no inbound firewall rule.

## Automatic connections

With an updated client and router, leave **Relay host** blank. Unlock your
account and choose **Review nearby router**. Check the fingerprint with its
operator once. After you approve it, Wobbegong saves the key and reconnects
on future unlocks. If nothing appears, open **Settings → Connections** and enter the host.
Your home internet gateway is only a Wobbegong router if it runs Wobbegong.

**Settings → Connections** remembers your choices for the next launch. Quit and reopen
Wobbegong after saving. Use **Only routers I choose** to reconnect to your
routers without discovery. **Offline** disables mesh connections, including
manual connections. Separately, you can require two different routers for
outgoing routed messages. A DM waits in the local queue when a second
forwarding router is unavailable. Otherwise the app warns about reduced
privacy on a single router. These settings cover the mesh. Opening external
content or fetching media has separate privacy implications.

Use **Router only** to avoid connecting directly to contacts. Open **Settings → Connections**,
select **Router only**, save and restart the client. Approve your router by checking its
fingerprint. It can still see your IP address. The client disables LAN
discovery and accepts mesh traffic through its approved router tunnels.
No inbound port forwarding is needed on the client.

You can open an existing vault or create an account without a router.
Connect to a router before making an invitation. If an old invitation
uses a direct address, ask the sender for a fresh one after they connect
to a router. A previously approved tunnel can provide a return address
for queued messages while offline. **Retry paused** means a saved copy
may contain your previous address. It stays on this device. Restoring
your previous mode and restarting allows retries and may disclose that
address. Copies already sent cannot be recalled. **Strict**
remains a separate choice and can require a second router.

After reconnecting, the client can retry withdrawals recorded by this
build until the invitation expires. Earlier withdrawals do not have the
local marker needed to retry them safely in Router only mode.

In automatic mode, a client with no configured routers can send a short IPv4 broadcast
on UDP 19410 after unlock. A managed router on a private IPv4 address can
answer with its TCP port. Nearby devices can tell that Wobbegong is in use
and see local IP addresses. The packets contain no account name, key or
message. Do not forward UDP 19410 to the internet. If your LAN blocks
broadcasts, use the router host or a verified invitation. Pass
`--no-relay-discovery` to a managed router to disable replies.

There is no public router list. An administrator can provision a
[signed private router list](https://github.com/bouldinnathan/Wobbegong/blob/main/docs/PRIVATE_ROUTER_DIRECTORY.md) for
automatic first connection. Existing manual settings take priority.

## Set up a router

Use the [current router installer](https://github.com/bouldinnathan/Wobbegong#router)
as the user who will run the service. The original v0.1.2 installer requires a
specific IP. The updated installer asks two questions on a fresh installation.

1. **Which address should people use?** Press Enter to use the suggested
   private address on TCP 19410. Wobbegong checks that interface again at
   each service start. For a fixed address, type one assigned to this computer,
   such as `192.168.1.50`. To change the port, use `192.168.1.50:20000` or
   `[fd00::50]:20000`. If no private address is available, Enter lets the
   installed service wait and retry. Downloading packages requires internet access.
2. **Do you have another Wobbegong router?** Press Enter to run independently.
   People can connect using the address and fingerprint printed at startup.
   To join an existing network, enter the other Wobbegong router's hostname
   or IP and compare its fingerprint with the operator. A failed connection
   lets you retry, change the address, start independently or quit.

Keep access to the chosen TCP port limited to trusted LAN or VPN peers.
The installer leaves firewall rules alone. It preserves the existing router
configuration and identity on reinstall.

The router can forward encrypted messages and hold temporary mail, directory
records and encrypted media before anyone signs in. To stop accepting new
media copies, choose `pause` in [Router Settings](#choose-how-this-computer-helps).
Choose `off` to stop the router and disable automatic startup.

Run this on the router as its service user to display the public fingerprint.

```sh
/usr/bin/wbg --data-dir "${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router" relay fingerprint
```

To connect an independent router to another one later, run
`/usr/bin/wbg relay trust HOST` with the other router's hostname or IP.
After checking its fingerprint, copy the full returned address and key into
the `WBG_ROUTER_BOOTSTRAP` line in `~/.config/wobbegong/router.env`,
replacing `none`. If you set `XDG_CONFIG_HOME`, use that directory in place
of `~/.config`. For a running router on v0.1.4 or later, use
`wbg updates restart router now`. Earlier packages use
`systemctl --user restart wobbegong-router.service` without the withdrawal check.

## Choose how this computer helps

The Linux packages include **Wobbegong Router Settings** in
the applications menu. On the router computer, open it as the user who
installed the router, or run this in a terminal.

```sh
wbg router settings
```

Press Enter to close without changing anything. If you installed only
the chat client, run the [router installer](https://github.com/bouldinnathan/Wobbegong#router)
first. It sets up a separate service for a trusted LAN or VPN. You can
leave it running without creating an account. **Settings → Connections → Help the network**
also explains how to find these controls. A paired browser cannot start
or stop the system service.

| Type | Effect |
| --- | --- |
| `off` | Stop this router now and disable automatic startup. Delivery may be delayed. Keep the identity, pending mail, settings and stored copies. |
| `on` | Start the configured router now and enable automatic startup again. It retries the approved upstream if one is configured. |
| `qr` | Show the running router’s [invitation](#share-a-router-invitation) as a QR code. Available when the router is accepting traffic. |
| `pause` | Refuse new media copies. In-progress transfers may finish. Keep forwarding messages and serving retained copies. |
| `resume` | Accept new encrypted media copies within the router's configured quota. |
| `drain` | Refuse new forwarding, mailbox deposits, media uploads and directory registrations. Leave the service running so recipients can collect queued mail. |
| `cancel` | End a drain and restore the previous media pause setting. |
| `limits` | Edit storage, retention and separate rates for forwarding and serving stored data. Press Enter to keep a value. After saving, you can restart a running router to apply the changes. |
| `refresh` | Show the current status again. |

For APT and pacman installations, **on** and the restart offered after
**limits** check the installed package and this login’s
[saved system withdrawals](#check-a-system-package-notice). If the check
fails, the menu makes no startup or restart request. You can still save
limits or stop the router. The packaged user service also checks
[before startup](#check-before-a-service-starts). The separate user
archive installed by `install-router.sh` has its own update path.

The menu shows only the applicable choices. Pause and drain both survive
restart. Use `refresh` to check queued work before stopping. Draining keeps
hosted copies. Read the [drain and withdrawal guide](https://github.com/bouldinnathan/Wobbegong/blob/v0.1.8/docs/ROUTER_LINKS.md#drain-a-router-before-stopping-it)
before removing any copies. Running the updated installer again preserves a previously
disabled, configured router. A standalone first router waits for peers.
An upstream connection is useful only after the other operator has
[approved the return path](https://github.com/bouldinnathan/Wobbegong/blob/v0.1.8/docs/ROUTER_LINKS.md).
The suggested router name comes from its saved public identity. It
doesn't identify an owner or earn account credit. To manage your own
router from an unlocked account, follow [Link your own router](https://github.com/bouldinnathan/Wobbegong/blob/v0.1.8/docs/ROUTER_LINKS.md#link-your-own-router).
The optional link requires approval on both computers.

### Automatic limits

Without saved router limits, Linux checks local link speed and power at
startup. Forwarding messages and serving stored data each get a separate
allowance of **128–1024 KiB/s**. Both can be used at once. Each defaults to
128 KiB/s on battery or a link of 10 Mbps or slower, and 256 KiB/s when
the speed is unknown. The router doesn't test your internet connection
or check your data plan. Choose lower limits or turn it off if needed.

The default media quota is **64 MiB** with **24 hours** of retention for
new copies. Even with a larger saved quota, the router checks the disk
holding the encrypted blocks before accepting a new copy. It leaves
**256 MiB** free plus room for database journal writes. Low or unknown
free space pauses new copies. Existing copies keep their expiry dates and
message forwarding continues. Other programs can still use that free space.

Run `wbg router limits` to see saved values or the current suggestions.
Use `wbg router limits suggested` to see what Linux would choose now
without changing any saved settings.
Saving even one setting fixes all five values, including both rates, for
future starts. For example, to give a running router 128 MiB for media
and save the other displayed values, run

```sh
wbg router limits --media-mib 128 && systemctl --user restart wobbegong-router.service
```

Restarting briefly interrupts forwarding and starts a stopped service.
If you want the router to stay off, save the limits without restarting.
Existing data and expiry dates stay intact. See the
[router limits guide](https://github.com/bouldinnathan/Wobbegong/blob/v0.1.8/docs/ROUTER_LINKS.md#change-router-limits)
for defaults, reserved space and bandwidth allowances.

## Share a router invitation

On the installed router, run this as the user who installed it.

```sh
wbg router invite
```

For a custom profile, use `wbg --data-dir "$profile" relay invite`.
On a desktop, open **Settings → Connections** and select **Copy router invitation** next
to a saved, connected router. The app checks that the live key still
matches the saved key before copying. If the browser blocks clipboard
access, the app checks again and selects the invitation on one line.
Press **Ctrl+C** or use **Copy** before leaving the field. The field
disappears when you leave it. Share only with people you trust.

To connect a nearby phone, choose **qr** in Router Settings or run

```sh
wbg router invite --qr
```

Scan the terminal with a trusted offline QR reader and copy the result
as text. In Wobbegong, select **Use an invitation**, paste the text and
connect. Anyone who can see the terminal or its scrollback can read the
address and public key. A trusted invitation supplies the expected key
so you may see no separate fingerprint prompt. If you cannot verify who
displayed the code, ask the operator for the fingerprint separately.

In **Settings → Connections → Home relay**, you can paste the full invitation directly.
The field shows only the address and confirms that the key is included.
**Change port** keeps the key for the same host. If you edit the host,
paste its invitation or choose **Use a host** to review its fingerprint.
Closing Mesh discards the pasted key and cancels a pending preview.

For a custom profile, use `wbg --data-dir "$profile" relay invite --qr`.
Use a LAN or VPN address for the phone. If the terminal wraps the image,
widen it or use the one-line invitation instead.

Send the one-line invitation through a trusted channel. It contains
the router's address, TCP port and public key. Choose **Use an invitation**
on the other device and paste the line. The address must be reachable
from that device. A loopback address works only on the same computer.
An invitation connects to a router. It grants no account access or
permission to forward in the reverse direction.

For unattended `wbg peers connect`, supply the full verified invitation
or an address whose key was saved previously. A changed key stops the
connection. Keep the old key and check with the operator before replacing it.

## Messaging across two routers

From v0.1.3, only one router needs to accept the connection. Update and
restart both routers and clients. Each client can stay connected to its
own router. On the router that initiated the link, run
`wbg router fingerprint`. Share the fingerprint with the upstream operator
over a trusted channel. That operator runs `wbg router links` and then
`wbg router approve`, checking the fingerprint before accepting.

Run `wbg router links` again on both hosts. Look for **return forwarding
available**. If a DM is pending, open **Settings → Connections → Network diagnostics** to
see whether it is queued on this device or waiting for the recipient’s
receipt. Check for missing approval or an older router before changing
network settings. A retry keeps the original message.

Use the earlier fingerprint command with `status` instead of `relay fingerprint` to see
`mailbox_pending`, `mailbox_evicted_since_start` and
`mailbox_expired_since_start`. Counts refer to encrypted frames. A queue
expires after 30 days with no new frame for that destination. Only a
recipient receipt confirms delivery.

## Updates

For a package-only update on any supported distribution, use
[Update only Wobbegong](#update-only-wobbegong). The following system
update options remain available.

Run `wbg updates` to compare installed and running versions and check
the update schedule, including the Wobbegong-only timer on v0.1.8.
On v0.1.5, check that timer [directly](#update-only-wobbegong). A
successful system update can leave an older process running.

Ubuntu and Debian show separate
results for refreshing package lists and installing updates. A schedule
can be on even when the last job failed. If the refresh failed, inspect
`systemctl status apt-daily.service` locally and resolve any errors from
`sudo apt-get update` before upgrading. If installation failed, check
`systemctl status apt-daily-upgrade.service` on Ubuntu or Debian, or
`systemctl status wobbegong-arch-updates.service` on Arch or Manjaro.
These jobs cover the system. Their results alone cannot confirm that
Wobbegong changed. A missing run record after reboot is inconclusive.

If switching from the old package repository, use the current install
command for the same role. A failed refresh or rejected package restores
the previous feed settings. Setup preserves your router identity and vault.

Ubuntu and Debian setup also checks
the refreshed Wobbegong feed for a signed offer at least as new as your
installed package. If you see **No valid Wobbegong offer**, keep your
data and check the publisher's security advisory before trying again.
An empty listing alone cannot tell you why the package is unavailable.
Setup checks the installed revision before changing automatic update
settings or starting a service.

On Arch and Manjaro, rerunning the v0.1.8 installer also requires
the same or a newer Wobbegong revision. If pacman cannot find a matching
target, keep your installed version and check the feed before retrying.
Setup verifies the installed package before enabling services or changing
automatic updates. The full system upgrade still requires your consent.

Ubuntu and Debian use `sudo apt-get update && sudo apt-get install --only-upgrade wobbegong`.
Arch and Manjaro use `sudo pacman -Syu`, which upgrades the entire system.
Afterward, check the installed revision with `dpkg-query -W wobbegong`
or `pacman -Q wobbegong` respectively. A successful system upgrade can
leave Wobbegong unchanged. Confirm the intended revision before restarting.
For v0.1.8 the package revision should read `0.1.8-1`. Reopen the desktop
from its menu. For services, run `systemctl --user daemon-reload` and use
the [checked restart commands](#schedule-one-restart). The headless vault
starts locked. [Pair the browser again](#pair-a-headless-client) and
enter your vault passphrase.

### Check a system package notice

Run the [saved installer](#save-the-installer-for-optional-commands) as your
login user. This check applies to APT and pacman installs, including routers.

```sh
sh "$HOME/wbg-install-0.1.8/install-linux.sh" --check-system
```

The check reads the installed package revision, then contacts GitHub for
the publisher key, notice and signature. It requires curl, GnuPG, Python 3
and flock. It does not request sudo, fetch a package, open a vault or
change any service. `wbg updates` remains a local status check.

| Exit code | What to do |
| --- | --- |
| 0 | The installed revision matches or exceeds the signed offer. Keep it. |
| 1 | The result is unknown. Check the package database, connection, clock and publisher. |
| 2 | A newer revision is signed. Confirm your package manager offers it before upgrading. |
| 3 | Read the warning. If your revision is affected, keep the profile and follow the publisher’s security advisory, even if a correction is already listed. |

The check remembers the highest withdrawn revision seen by this login
under `$XDG_STATE_HOME/wobbegong-installer` (default
`~/.local/state/wobbegong-installer`). The system and portable records
are separate. A corrected notice can warn you even if you missed the
pause.

Once this login has seen a system withdrawal, the installer
requires a package **newer than the last withdrawn revision**. This
applies to setup, unattended setup, repair, preparing an offline transfer
and installing one. Each machine uses its own saved notices. Run the check
on the connected computer before making an offline transfer. If a mirror
is behind, wait for the corrected package. Keep your profile and the
saved restriction.

Run `wbg updates` to check the installed system package against that
saved restriction without connecting to GitHub. If the package is
affected, the CLI shows the installed revision and withholds
restart instructions. Check the advisory and obtain a corrected signed
package. If the record is busy or unreadable, wait for setup or the notice
check to finish and check the private directory’s permissions.

The installer does not check online for notices during setup. A fresh
login may have no record. Direct package manager commands, system update
timers and other logins do not read this login’s restriction. A failed
refresh can leave a withdrawn version in the package listings. The
notice cannot verify files already on disk.

### Check before a service starts

The router and headless user
services run this local check before starting, including at boot and
when you start them with `systemctl --user`. To check manually, run

```sh
/usr/bin/wbg updates check-activation
```

Success is silent. The command checks the installed APT or pacman
revision, saved withdrawals and the three programs’ version labels.
It does not contact GitHub, select a vault or start a service. A failed
check skips startup. An already running process stays up until it stops
or restarts. On Arch and Manjaro the startup check waits up to 15 seconds
for pacman to release its database lock. If an update takes longer, let
it finish, then check again and start the service below. Never remove the
lock to force a start.
For a withdrawal, install a corrected signed package first.

If you set `XDG_STATE_HOME`, use the same location in your terminal and
the systemd user manager. A different location can hide an earlier
withdrawal. This check depends on the packaged service or desktop
launcher and the record already saved for that login. It cannot detect
a missed notice or protect a program launched directly.

After fixing the cause, start only the service you use. Check its status
even if the start command succeeded. A skipped service can be inactive.

| Service | Start and check |
| --- | --- |
| Router | `systemctl --user start wobbegong-router.service && systemctl --user is-active wobbegong-router.service` |
| Headless | `systemctl --user start wobbegong-headless.service && systemctl --user is-active wobbegong-headless.service` |

### Offline APT update

The installer can update an offline Ubuntu 24.04,
Ubuntu 26.04 or Debian 13 machine. It must already have an older Wobbegong package from
the official feed, the installed publisher key and all required dependencies.
For Arch and Manjaro, use the online [Wobbegong-only update](#update-only-wobbegong)
or a full system update with `sudo pacman -Syu`.

Confirm the exact package version independently from the approved release.
Use the same version in both commands. The public release example below
uses `0.1.8-1`. Each computer needs its own [verified installer](#save-the-installer-for-optional-commands).
Run these commands without any role flags.

**On a connected Linux machine**, choose a new folder that does not exist
yet. This fetches only the current stable APT package and signed feed
indexes. It needs no `sudo`.

```sh
sh "$HOME/wbg-install-0.1.8/install-linux.sh" --prepare-offline 0.1.8-1 "$HOME/wbg-transfer"
```

Copy only the `wbg-transfer` folder to the receiving user's home directory.
Keep vaults, credentials, scripts and keys out of the transfer.

**On the offline machine**, use its own trusted installer and existing
publisher key. The installer verifies the signed feed and package locally
and requires a version newer than the installed one.

```sh
sh "$HOME/wbg-install-0.1.8/install-linux.sh" --offline-update 0.1.8-1 "$HOME/wbg-transfer"
```

The update uses temporary APT lists, keeps service settings and automatic
update preferences, and leaves restarts to you. A snapshot can be old
even when correctly signed. An offline machine cannot check for newer fixes
or publisher revocations. If the version or publisher is in doubt, stop
and verify on a trusted connected machine.

### Schedule one restart

You can schedule a restart **after you update
the public package** with APT or pacman. Scheduling installs nothing. Run
the command as the Linux user running the active systemd user service.
Omit `--profile`, `--data-dir` and `--service-vault`.

The CLI checks that the installed executables match the package version and
records the exact package revision. It also checks this login’s
[saved system withdrawals](#check-a-system-package-notice). At the
deadline it repeats these checks in the same state directory. A withdrawal
recorded after scheduling can therefore prevent the restart. Cancellation
is still available while a timer is pending.
**Older timers can lack these checks.** After
installing a build with these checks, cancel any old timer and schedule a
new one using the commands below.

Pick a quiet time. A restart interrupts active transfers and router
forwarding. For headless, `--lock-vault` confirms that the restart will
lock the vault. You will need a fresh browser pairing and the passphrase.

| Service | Restart now | Restart in 15 minutes | Cancel a pending restart |
| --- | --- | --- | --- |
| Router | `wbg updates restart router now` | `wbg updates restart router 15` | `wbg updates cancel router` |
| Headless | `wbg updates restart headless now --lock-vault` | `wbg updates restart headless 15 --lock-vault` | `wbg updates cancel headless` |

Choose one action. An immediate restart checks the package first and
leaves a stopped service stopped. Cancel a pending timer for that service
before requesting an immediate restart.

Choose a whole number of minutes from `1` to `1440`. Run `wbg updates` to
see pending restarts. Each role can have one pending timer. The timer disappears
if the systemd user manager stops or the host reboots. If you stop the
service before the timer runs, systemd leaves it stopped. Wobbegong also
checks that a previously running service is active after the restart.
A skipped start counts as a failure.

If `wbg updates` reports a failed restart, check the service with
`systemctl --user status wobbegong-router.service` or
`systemctl --user status wobbegong-headless.service`. Leave a working
service running. [Repair the package](#repair-an-installed-linux-package)
if needed, then schedule a fresh restart for the installed revision.
The checks cannot prevent changes during the restart or guarantee startup
with local unit overrides, service settings or runtime failures.

## Remove Wobbegong

Close Wobbegong on all accounts. This removes the package for **everyone
on this machine**. If several Linux users enabled Wobbegong services, each
additional user should first run `systemctl --user disable --now` with the
name of their service, `wobbegong-headless.service` or `wobbegong-router.service`.

The v0.1.8 uninstaller handles the Wobbegong-only timer and service.
If you still use the v0.1.5 uninstaller and enabled that timer, first use
the [update command](#update-only-wobbegong) with `--update-only --manual-updates`.

Sign in as the service user. Run `/usr/bin/wobbegong-uninstall --check`
for a preview, then run `/usr/bin/wobbegong-uninstall` and type `remove`
when ready. The tool requests administrator access. It stops this user's
Wobbegong services, removes the public package and its feed, and removes
Wobbegong's own automatic update settings and timer. It leaves shared APT
timers, login lingering, signing keyrings, other repositories and your data
in place. Reinstall with the same Linux user to reuse your data.

The v0.1.2 packages have no removal tool. With a trusted checkout containing
the tool, run `sh packaging/wobbegong-secure-linux/uninstall-release.sh`
from its root. For package-only removal, first disable the services as
above and turn off [Wobbegong's scheduled updates](https://github.com/bouldinnathan/Wobbegong#updates).
Then run `sudo apt-get remove wobbegong` on Ubuntu or Debian, or
`sudo pacman -R wobbegong` on Arch or Manjaro. This leaves the feed configured.

If the tool reports a modified file, review it with your administrator.
Keep any unrelated settings. If removal fails after services stop, the
package may still be installed. Run `systemctl --user enable --now` with
the name of each service you want to resume.

### Permanently delete local data

**This can permanently lock you out of your account and change your
router identity.** Skip these steps if you plan to reinstall.

1. Before uninstalling, run `/usr/bin/wbg vault list` as the account owner.
   Record the exact vault folder for each profile you intend to erase,
   including any custom locations. Check the account and device first.
2. Stop all instances and complete removal. If you want to retain access,
   [verify a separate backup](#check-a-stopped-vault-backup) of the full vault and your passphrase before
   proceeding. Keep the router state if you want to preserve its identity.
3. In your file manager, select only the intended vault folder containing
   the matching `vault.db` and `vault.salt`. Check for other profiles,
   shared files and linked directories before deleting anything. Delete
   only the selected account's files. Never delete the entire parent
   directory just because it contains a vault.
4. To discard the router separately, remove only its confirmed state
   folder, normally `~/.local/state/wobbegong-router`. Review
   `~/.config/wobbegong` and the router's
   `~/.config/systemd/user/wobbegong-router.service.d/20-address.conf`
   before removing unwanted settings. Respect custom `XDG_STATE_HOME`
   and `XDG_CONFIG_HOME` locations.
5. Review the selected items in Trash before deleting them permanently.
   Local deletion leaves other devices, backups and other people's copies
   untouched.

For setup and release status see the
[public README](https://github.com/bouldinnathan/Wobbegong#readme).
