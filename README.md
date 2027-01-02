# Wobbegong

Encrypted chat for Ubuntu 24.04 and 26.04, Debian 13, Arch Linux and Manjaro on x86-64.
This release is experimental. Avoid sensitive conversations. [Security policy](SECURITY.md)

Paste this in a desktop terminal as your regular user to install **v0.1.8**.
You need `curl` and `sudo`. [Missing a tool?](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#fix-missing-tools)
On Arch and Manjaro, press **Enter** or type `n`, `no` or `w` to install
only Wobbegong this time. Type `y` to upgrade the entire system or `q` to quit.
[Install only Wobbegong](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#update-only-wobbegong) · [Already installed?](#updates) · [No administrator access?](#portable-linux-desktop)

```sh
(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Install $tool first, then retry." >&2; exit 1; }; done; wbg_install=$(mktemp) && trap 'rm -f "$wbg_install"' EXIT && curl --proto '=https' --tlsv1.2 -fsSL https://github.com/bouldinnathan/Wobbegong/releases/download/v0.1.8/install-linux.sh -o "$wbg_install" && printf "%s  %s\n" ea5ef59f4d529a2ec6ef1b7287ea1071b48e8745b68582197108371aeba83c25 "$wbg_install" | sha256sum -c - && sh "$wbg_install" --desktop)
```

At the separate scheduling prompt, **Enter** keeps your current schedule,
even a full-system one. After choosing Wobbegong only, type `y` there to
schedule daily Wobbegong-only updates.

**Checksum failed?** Copy the entire current command and keep the checksum
check. If it fails again, stop before running the installer.

Keep the suggested name or choose your own, then set a vault passphrase.
The desktop window pairs automatically on supported browsers. If prompted,
run `/usr/bin/wbg ui access-code` as the same user. Thunderbird, Signal and
Firefox are optional. Open **Wobbegong** from your application menu or run
`wobbegong`. Both reconnect to approved routers after unlock.
Keep your vault files and passphrase. You need both after a restart.
Allow session storage for pairing. If the window does not appear, keep the
launcher open and run `/usr/bin/wbg ui url` in a second terminal.

Compare contact safety codes through another channel. **Require verified
contacts** blocks sending new messages and attachments until you verify.
To [start a voice call](clients/wobbegong-secure/README.md#voice-calls-in-dms),
update both clients, open a DM and choose **Voice call**. The other person
chooses **Answer**. You only need microphone access.
To try the [linked-device preview](#one-account-on-several-devices), keep your original
vault and start with a fresh profile on the second device.
[What Wobbegong stores and shares](docs/PRIVACY.md) ·
[Known limits by build](docs/LIMITATIONS.md#which-build-does-this-describe)

**[Watch Together](docs/MEDIA.md#watch-parties)** syncs play, pause and
seek on shared YouTube links in DMs and Space channels. On the development
desktop, choose **Open local copy** for an MP4 or WebM. For a YouTube
link in the Linux desktop, choose **Play here** and then **Play video**.
Use a current `yt-dlp` with EJS and Node.js 22 or newer. Older helpers can
fail even when the video opens in a browser. **Play video** fetches an
eligible video once and **Download video**
saves it. **Attach to DM** puts a small enough copy in your draft so your
contact can play it without visiting YouTube. You can also load the YouTube
player without a developer key.
The published v0.1.8 still requires [additional setup](docs/MEDIA.md#hosted-media-provider-adapters).
You can also share an uploaded video in a DM without contacting YouTube.

Simple view gives chats more space. Use the gear for
Settings and **+** for attachments. Under **Privacy**, High uses local
and permitted Wobbegong copies. Paranoid waits for your tap. Choose
[Custom](clients/wobbegong-secure/README.md#choose-what-loads-in-a-chat)
to control individual previews, read receipts, typing and alerts.

Long messages start folded. Select the line count to expand a message,
or **Copy full text** to copy it with its original formatting.

## Connect to a relay

Enter the operator’s hostname or IP at signup or under **Settings → Connections**. Host-only
setup uses **TCP 19410**. Use `host:port` for a custom port, including
`host:8080` for older relays. Compare the fingerprint with the operator
through a trusted channel before choosing **Trust and connect**. Without
that comparison, you trust whoever answered first. The app remembers the
key and reconnects after unlock. If it changes, verify the replacement
before removing the old entry in Mesh.

Leave the field blank to create a local account. After unlock, automatic
mode can show nearby routers for review. Use **Settings → Connections → Only routers I choose**
to disable discovery. No public list or inbound desktop port is needed.
To skip reconnecting, use **Open offline** from the desktop
entry or launch `wobbegong --offline` after quitting the app.

## Headless client

Close the desktop app if it has this vault open. Sign in to the Linux host
as the user who will run the service, then paste this command.

```sh
(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Install $tool first, then retry." >&2; exit 1; }; done; wbg_install=$(mktemp) && trap 'rm -f "$wbg_install"' EXIT && curl --proto '=https' --tlsv1.2 -fsSL https://github.com/bouldinnathan/Wobbegong/releases/download/v0.1.8/install-linux.sh -o "$wbg_install" && printf "%s  %s\n" ea5ef59f4d529a2ec6ef1b7287ea1071b48e8745b68582197108371aeba83c25 "$wbg_install" | sha256sum -c - && sh "$wbg_install" --headless)
```

As the service user, run this on a fresh installation. This also corrects
the **v0.1.0** instructions, which assumed a vault had been explicitly selected.

```sh
/usr/bin/wbg ui url && /usr/bin/wbg ui access-code
```

If you explicitly selected a service vault, use
`/usr/bin/wbg --service-vault ui url && /usr/bin/wbg --service-vault ui access-code`
instead. [Check which command applies](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#pair-a-headless-client).
Open the printed URL on the host and paste the five-minute code. For a
remote host using the default port, run this on your workstation and leave
the tunnel open.

```sh
(printf 'SSH login (user@host): ' && IFS= read -r host && test -n "$host" && ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:28421:127.0.0.1:28421 -- "$host")
```

Open `http://127.0.0.1:28421/` on the workstation and create or unlock the
service's vault. The vault locks after restart. Keep the browser port private.
If you lose a paired browser, [review or end its access from the host](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#if-a-paired-browser-is-lost-or-untrusted).

## Router

Paste this on the router host as the user who will run the service.

```sh
(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Install $tool first, then retry." >&2; exit 1; }; done; wbg_install=$(mktemp) && trap 'rm -f "$wbg_install"' EXIT && curl --proto '=https' --tlsv1.2 -fsSL https://github.com/bouldinnathan/Wobbegong/releases/download/v0.1.8/install-linux.sh -o "$wbg_install" && printf "%s  %s\n" ea5ef59f4d529a2ec6ef1b7287ea1071b48e8745b68582197108371aeba83c25 "$wbg_install" | sha256sum -c - && sh "$wbg_install" --router)
```

**First router? Press Enter at both router questions.** The installer
suggests this computer’s private address on **TCP 19410**. Enter accepts
that choice, then starts an independent router that others can connect to
directly. No Wobbegong account is needed. Arch and Manjaro ask separately
before upgrading the entire system.

To use a fixed address, type one shown for this computer, such as
`192.168.1.50` or `192.168.1.50:20000`. To join an existing network, enter
the **other Wobbegong router’s** name or IP at the second prompt and check
its fingerprint with its operator. No public router is selected automatically.

**Using two routers?** Update both routers and clients. Run `wbg router links`
on both routers. The operator who sees **incoming** verifies the other
router’s fingerprint, then runs `wbg router approve`. Check for **return
forwarding available** on the outgoing side. See [two-router DMs](docs/ROUTER_LINKS.md)
if the message or its receipt stays pending. Run
[`wbg router doctor --dm`](docs/ROUTER_LINKS.md#if-messages-only-travel-one-way)
on each router to see what to check next.

The service starts at boot. Automatic setup checks the selected network
interface again on startup and waits if no private address is available.
Existing installations keep their settings and identity. Restrict inbound
access to trusted LAN or VPN peers. The installer leaves firewall rules
unchanged. See [router exposure and emergency shutdown](docs/ROUTER_LINKS.md#public-exposure-review).
Use [optional router linking](docs/ROUTER_LINKS.md#link-your-own-router)
for checking uptime and pausing new media uploads. On your account
computer, run [`wbg nodes manage`](docs/ROUTER_LINKS.md#pick-a-saved-router-by-number)
to choose a linked router by number or give it a private name.
Contribution credit is still planned. A router can keep helping without
an account.

Display your router's address and fingerprint to share with other users.

```sh
/usr/bin/wbg router fingerprint
```

Run `wbg router invite` or choose
**Settings → Connections → Copy router invitation** beside a saved, connected router.
Share the single line privately. The other person can choose **Use an
invitation** and paste it without typing a key. See the
[invitation guide](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#share-a-router-invitation).

Open **Wobbegong Router Settings** from the Linux applications menu
or run `wbg router settings` to pause new media copies while forwarding
messages, or to stop the router and disable automatic startup. See
[router controls](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#choose-how-this-computer-helps).

Run `systemctl --user status wobbegong-router.service` for service health.
See the [Linux guide](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md)
for startup, pairing and upgrade details. The [Linux hosting guide](docs/LINUX_HOSTING.md)
covers separate service limits, backups, NAS-hosted VMs and an experimental
rootless router container.
For [unattended setup](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#unattended-setup)
on Arch and Manjaro, choose Wobbegong alone or explicitly allow a full system upgrade.

## Portable Linux desktop

Use this option for a separate desktop without administrator access. It needs
x86-64 Linux with glibc 2.39 or newer, libgcc, Python 3.9+, curl, flock,
GnuPG and zstd. It installs under `~/Wobbegong-portable`, opens a separate
vault and leaves system packages and services alone.

```sh
(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Install $tool first, then retry." >&2; exit 1; }; done; wbg_install=$(mktemp) && trap 'rm -f "$wbg_install"' EXIT && curl --proto '=https' --tlsv1.2 -fsSL https://github.com/bouldinnathan/Wobbegong/releases/download/v0.1.8/install-linux.sh -o "$wbg_install" && printf "%s  %s\n" ea5ef59f4d529a2ec6ef1b7287ea1071b48e8745b68582197108371aeba83c25 "$wbg_install" | sha256sum -c - && sh "$wbg_install" --portable 0.1.8-1 && "$HOME/Wobbegong-portable/current/start")
```

Reopen with `"$HOME/Wobbegong-portable/current/start"`. Keep the `data/`
folder private. To update, close the app and use the latest portable
command on this page or [check the signed stable channel](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#signed-portable-channels).
Portable updates are manual.

## Updates

**Already installed with APT or pacman?** On v0.1.7 or later, run this to
update only Wobbegong. Reopen the app after the update finishes.

```sh
wbg updates install
```

**On v0.1.8**, the local Linux desktop [checks for signed updates](clients/wobbegong-secure/README.md#update-wobbegong)
after the first unlock. **Yes** opens the update process. **No** skips this
launch. Offline launches and remote browsers skip the automatic check.

For a manual check on v0.1.7 or later, open the gear and choose **Update → Check for updates**.
When a signed update is available, select **Update Wobbegong**. On
v0.1.6, use **Account and Vault → Update → Update Wobbegong only**.
Confirm in the terminal and enter your
administrator password if asked. After it reports success, reopen the app.
From a paired browser or the default stable portable app, use **Copy update
command** and run it on the host. Quit the portable app first.

**Still on 0.1.5-1?** For APT or pacman, paste this once, then reopen the
desktop to get the Update button. The command updates only Wobbegong and
stops if system dependencies need upgrading. It leaves your role, vault,
running services and update schedule alone. For portable installs, use the
[portable command](#portable-linux-desktop) instead.

```sh
(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Install $tool first, then retry." >&2; exit 1; }; done; wbg_install=$(mktemp) && trap 'rm -f "$wbg_install"' EXIT && curl --proto '=https' --tlsv1.2 -fsSL https://github.com/bouldinnathan/Wobbegong/releases/download/v0.1.8/install-linux.sh -o "$wbg_install" && printf "%s  %s\n" ea5ef59f4d529a2ec6ef1b7287ea1071b48e8745b68582197108371aeba83c25 "$wbg_install" | sha256sum -c - && sh "$wbg_install" --update-only)
```

The v0.1.8 installer can update only Wobbegong daily around 04:00 local
time. Add `--auto-updates` after `--update-only` before the closing `)`.
Use `--manual-updates` to
turn off Wobbegong scheduling. The new timer replaces the old Wobbegong
schedule and leaves independent system updates alone.
For [limited setup and repair](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#update-only-wobbegong),
add `--wobbegong-only` to the role or repair command.

The current Linux package is **0.1.8-1**. Run `wbg updates` to compare
installed and running versions and check the update schedule.

If you installed from the former release repository, rerun the command for
your install type once to switch your package feed to this repository.

If you choose system-wide setup, the installer offers system-managed updates.
If enabled, Ubuntu and Debian add the Wobbegong feed to
`unattended-upgrades`. Arch and Manjaro schedule
`pacman -Syu` at about 04:00 local time when enabled. That upgrades the
**entire host**.
Running Wobbegong processes use the new files on their next restart.
After updating, close and reopen the desktop app. For a router, run
`wbg updates restart router now` as the service user. Forwarding pauses briefly.
For headless, run `wbg updates restart headless now --lock-vault` and unlock
the vault again. You can also [schedule or cancel a restart](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#schedule-one-restart).
Check the installed client with `/usr/bin/wobbegong --version`.
The installer can prepare and verify offline updates for
[APT](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#offline-apt-update)
and the [portable desktop](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#offline-portable-update).

| OS or install type | Download | Install | Update |
| --- | --- | --- | --- |
| Ubuntu 24.04, Ubuntu 26.04 or Debian 13, x86-64 | Included in the command | [Desktop](#wobbegong), [headless](#headless-client) or [router](#router) | [Wobbegong only](#updates) or `sudo apt-get update && sudo apt-get install --only-upgrade wobbegong` |
| Arch or Manjaro, x86-64 | Included in the command | [Desktop](#wobbegong), [headless](#headless-client) or [router](#router) | [Wobbegong only](#updates) or the full system upgrade `sudo pacman -Syu` |
| Portable Linux, x86-64 | Included in the command | [Portable desktop](#portable-linux-desktop) | Close the app and repeat the [portable command](#portable-linux-desktop). |

Ubuntu and Debian manual update.

```sh
sudo apt-get update && sudo apt-get install --only-upgrade wobbegong
```

Arch and Manjaro full system upgrade.

```sh
sudo pacman -Syu
```

To disable the older system-managed option on Ubuntu or Debian, use
`sudo rm -f /etc/apt/apt.conf.d/52wobbegong-updates`. On Arch or Manjaro, run
`sudo systemctl disable --now wobbegong-arch-updates.timer`.

[Official release downloads](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.8)
· [Source and binary terms](LICENSE_POLICY.md)

## Removal

The current uninstaller handles the Wobbegong-only timer. If you still use
the v0.1.5 uninstaller and enabled that timer, first run the [update
command](#updates) with `--update-only --manual-updates`.

Close the app. On packages that include the removal tool, run this as the
user who installed Wobbegong. It asks for confirmation before stopping
your services and removing the system-wide package, update settings and
feed. **Your vault, router identity and settings stay on disk.**

```sh
/usr/bin/wobbegong-uninstall
```

The v0.1.2 packages predate this tool. See the [Linux removal guide](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#remove-wobbegong)
for older installations, a preview and separate permanent deletion steps.

## Find your vault after reinstall

Sign in to the same Linux user account. If Wobbegong opens to **New account**
when you expect an existing account, stop there. Reconnect any drive that
holds the original vault and list known vaults without unlocking them.

```sh
/usr/bin/wbg vault list
```

Look for the folder containing both `vault.db` and its matching `vault.salt`.
Close the running app before switching folders. With Zenity installed, use
**Choose existing vault** from the application menu or run
`/usr/bin/wbg desktop --choose-vault`. Select the folder and enter
your original passphrase. See [more ways to find a vault](DEVELOPMENT.md#find-your-vault-after-reinstall)
for named profiles, moved folders and incomplete files.

## What Wobbegong is for

- **Keep control of your identity and conversations.** The goal is encrypted direct messages, communities, files, voice, and screen sharing with independently operated infrastructure. Relays carry ciphertext. A relay should be replaceable without taking your identity with it.
- **Keep useful conversations and files available.** The immediate priorities are verified invites, honest delivery receipts, offline delivery after restart, and safe recovery. The media design lets people reuse authorized encrypted copies and avoid calling the original provider on every view. Availability depends on who still holds a copy. [Media roadmap](docs/ROADMAP.md#media-reuse-and-provider-contact)
- **Let communities share useful resources by choice.** The long-term design lets volunteers offer bounded storage, relay bandwidth, or separately reviewed compute. Providers can withdraw. Empty disk and idle servers earn nothing, and basic messaging is available without contributing. Durable personal storage has a separate reciprocity design. Markets, payments, and external compute remain disabled. [Vision](docs/VISION.md) · [Capacity design](docs/COOPERATIVE_CAPACITY.md)
- **Test the Android app.** Stock Android and GrapheneOS share [one app](clients/wobbegong-android/README.md#try-an-existing-account-on-an-android-phone). You can test device linking on a spare ARM64 Android phone now.
- **Ship in stages.** Linux v0.1.0 was the first public release. The signed GrapheneOS trial must work without Google services. Broader Android distribution follows, then Apple platforms. Production security review remains open. [Delivery plan](docs/PROJECT_PLAN.md) · [Platform order](docs/PLATFORM_SUPPORT.md)

The crypto-economic moratorium and workload-safety moratorium are independent. The first keeps any live market or rewards disabled. The second keeps anonymous job intake and arbitrary external workloads disabled. [Capacity design](docs/COOPERATIVE_CAPACITY.md) · [Compute policy](docs/COMPUTE.md)

## Documentation map

- [Current progress](docs/PROJECT_TRACKER.md) and [roadmap](docs/ROADMAP.md)
- [Secure client](clients/wobbegong-secure/README.md) and [protocol](docs/WBG_E2E_SPEC.md)
- [Use one account on several devices in the Linux preview](#one-account-on-several-devices)
- [Build and install the internal Android test APK](clients/wobbegong-android/README.md)
- [Threat model](docs/THREAT_MODEL.md), [current limits](docs/LIMITATIONS.md), and [security reporting](SECURITY.md)
- [Operator design](docs/OPERATIONS.md), [imports](docs/IMPORTS.md), and [media](docs/MEDIA.md)
- [Full documentation index](docs/README.md) and [master design](MASTER_BUILD_PROMPT.md)

The separate [Wobbegong Local prototype](clients/wobbegong-local/README.md) runs on Python and stores plaintext. It has its own headless launcher and [private packaging fixtures](packaging/wobbegong-local-linux/README.md).

## Development and private testing

For unreleased changes on `dev`, [run a separate Linux preview](DEVELOPMENT.md#try-the-development-build).

**Linux v0.1.9 defaults to silent updates.** The new installer and native
APT and pacman packages enable Wobbegong-only updates on new and existing
desktops, routers and headless clients. This rollout replaces previous
Wobbegong schedule choices, including Manual and Ask first. Once enabled,
the timer needs no open window, terminal or password prompt.

An older computer with updates off must receive the new package once.
Use the normal system updater when the package is available. These commands
are optional. They require the new native client and administrator access.
Ask first and Manual last until the next normal installation or upgrade.

| Mode | Command | What happens afterward |
| --- | --- | --- |
| Automatic | `wbg updates automatic` | The system checks and installs Wobbegong updates every 15 minutes, even when the app is closed. |
| Ask first | `wbg updates ask` | The local desktop checks after unlock and every 15 minutes while visible. You choose whether to install. |
| Manual | `wbg updates manual` | Check when ready in **Settings → Update** or run `wbg updates install`. |

Run `wbg updates` to see the selected mode and timer status. The
[15-minute timer](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#development-update-modes)
never schedules a full system upgrade. After the package passes its checks,
Automatic restarts running desktops, headless clients and routers, including
on the first upgrade from v0.1.8. **The vault locks.** Unlock it again with
your passphrase. Calls end, transfers can be interrupted and unsent text in
the window can be lost. Stopped services stay stopped. Portable installs
still require manual installation. The [Android trial](clients/wobbegong-android/README.md#update-a-signed-trial)
has separate controls.

From a checkout, `./watch-coverage --recent` shows the latest changes,
`./watch-coverage --list UPDATES` tracks update support by platform,
`./watch-coverage --list V018` shows the v0.1.8 features and reliability fixes,
`./watch-coverage --list V017` shows the v0.1.7 interface tasks,
`./watch-coverage --list ROADMAP` shows open roadmap work and
`./watch-coverage --blockers` lists outstanding requests for help.

See [source builds and private packages](DEVELOPMENT.md) for build tools,
test invitations, archive installation and developer checks. Installing the
public Linux release requires no checkout or compiler.

## One account on several devices

Linux v0.1.8 includes an experimental linked-device preview. Use test
accounts and the **Wobbegong desktop launcher** on each Linux device.
Keep the original vault for recovery. Copying a vault reuses its device
identity and prevents separate revocation. A manually paired browser
shares the host’s vault and cannot run a separate linked inbox.
Android instructions below require a private test build. There is no
public Android APK yet.

**Live linked inboxes require the same pinned local test router**
(`127.0.0.1`) on all participating profiles. For a first trial, use
[separate profiles on one computer](clients/wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app).
The public build will reject a LAN address for this preview. Ordinary
desktop messages can still use your approved LAN or VPN router.

1. On a fresh [Linux profile](clients/wobbegong-secure/README.md#link-a-second-device-in-the-app-preview)
   or [Android test device](clients/wobbegong-android/README.md#try-an-existing-account-on-an-android-phone),
   choose **Link device**. Enter a separate device passphrase twice
   and choose **Create device request**. On older builds, start with
   **Use an existing account on this device**.
2. On the original desktop or [Android phone](clients/wobbegong-android/README.md#approve-a-linked-inbox-from-an-android-phone),
   open **Settings → Account → Approve a device
   or revoke a link**. Compare the full device ID on both screens before
   approving. On the new device, compare the original account ID and
   confirm the link.
3. Choose [contacts](clients/wobbegong-secure/README.md#copy-contacts-without-texts)
   or [shared history](clients/wobbegong-secure/README.md#set-up-shared-history-in-the-app).
   Linking alone leaves your conversations private. To sync a verified
   chat from [Android](clients/wobbegong-android/README.md#share-chats-from-android)
   or Linux, open the original device’s chat inspector and choose
   **Security → Linked devices · Preview → Shared history**. Check the
   contact and device IDs before choosing **Set up sharing**.
4. To send and receive while the original device is off, set up a
   [Linux inbox](clients/wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app)
   or [phone inbox](clients/wobbegong-android/README.md#check-a-linked-inbox-with-the-desktop-off)
   for each verified contact. The original device and contact must
   approve the same duration within 15 minutes. Keep the test router
   and contact’s client running. From the same Security panel, choose
   [My devices](clients/wobbegong-secure/README.md#review-inbox-approvals-on-the-original-desktop)
   to compare your approvals. Your contact can check
   [Their delivery devices](clients/wobbegong-secure/README.md#review-delivery-devices)
   to see which devices they accepted.
5. To use an existing link, open **Saved link** and enter the linked
   device’s passphrase. [Write a message](clients/wobbegong-android/README.md#write-from-sign-in)
   shows contacts with ready inboxes. **Review inboxes for new texts**
   lets you receive without sending drafts. **Read saved activity**
   works offline.

If you link both a phone and a second computer, you can also
[share your replies between them](clients/wobbegong-secure/README.md#share-linked-replies-while-the-original-is-off).
Each device needs its own approval. If you lose one,
[revoke its link](clients/wobbegong-secure/README.md#revoke-a-device-link)
and update your contacts. A device that misses the revocation can
retain access until its approval expires.
