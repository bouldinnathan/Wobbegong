# Wobbegong

Encrypted chat for Ubuntu 24.04, Debian 13, Arch Linux and Manjaro on x86-64.
This experimental release has not had an independent security review.
Avoid sensitive conversations. [Security policy](SECURITY.md)

Paste this once as your regular user to download and install **v0.1.2**.
You need `curl` and administrator access. Arch and Manjaro prompt before
upgrading the entire system. Scheduled updates are a separate choice.

```sh
(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Install $tool first, then retry." >&2; exit 1; }; done; wbg_install=$(mktemp) && trap 'rm -f "$wbg_install"' EXIT && curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/bouldinnathan/Wobbegong/073a963641e0a206de2932c6aaa23e47134d2be8/packaging/wobbegong-secure-linux/install-release.sh -o "$wbg_install" && printf "%s  %s\n" 00c2f6cf703741f641e2bd16239106cdaec74e7bc8796b59bc13a6626122ba2b "$wbg_install" | sha256sum -c - && sh "$wbg_install" --desktop)
```

Keep the suggested name or choose your own, then set a vault passphrase.
The desktop window pairs automatically on supported browsers. If prompted,
run `/usr/bin/wbg ui access-code` as the same user. Thunderbird, Signal and
Firefox are optional. Open **Wobbegong** from your application menu to return.
Keep your vault files and passphrase. You need both after a restart.
Allow session storage for pairing. If the window does not appear, keep the
launcher open and run `/usr/bin/wbg ui url` in a second terminal.

Compare contact safety codes through another channel. **Require verified
contacts** blocks sending new messages and attachments until you verify.
Direct calls are disabled pending independent review.
[What the release stores and shares](docs/PRIVACY.md#what-linux-v012-ships)

## Connect to a relay

Enter the operator’s hostname or IP at signup or under **Mesh**. Host-only
setup uses **TCP 19410**. Use `host:port` for a custom port, including
`host:8080` for older relays. Compare the fingerprint with the operator
through a trusted channel before choosing **Trust and connect**. Without
that comparison, you trust whoever answered first. The app remembers the
key and reconnects after unlock. If it changes, verify the replacement
before removing the old entry in Mesh.

Leave the field blank to create a local account. No inbound firewall rule
is needed for a desktop client. The app does not automatically find a
public relay. To skip reconnecting, use **Open offline** from the desktop
entry or launch `/usr/bin/wobbegong --offline` after quitting the app.

## Headless client

Paste this on your Linux host.

```sh
(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Install $tool first, then retry." >&2; exit 1; }; done; wbg_install=$(mktemp) && trap 'rm -f "$wbg_install"' EXIT && curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/bouldinnathan/Wobbegong/073a963641e0a206de2932c6aaa23e47134d2be8/packaging/wobbegong-secure-linux/install-release.sh -o "$wbg_install" && printf "%s  %s\n" 00c2f6cf703741f641e2bd16239106cdaec74e7bc8796b59bc13a6626122ba2b "$wbg_install" | sha256sum -c - && sh "$wbg_install" --headless)
```

As the service user, run this on a fresh installation.

```sh
/usr/bin/wbg ui url && /usr/bin/wbg ui access-code
```

If you explicitly selected a service vault, use
`/usr/bin/wbg --service-vault ui url && /usr/bin/wbg --service-vault ui access-code`
instead. Open the printed URL locally and paste the five-minute code.
For a remote host, run this on your workstation and leave the tunnel open.

```sh
(printf 'SSH login (user@host): ' && IFS= read -r host && test -n "$host" && ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:28421:127.0.0.1:28421 -- "$host")
```

Open `http://127.0.0.1:28421/` on the workstation and create or unlock the
service's vault. The vault locks after restart. Keep the browser port private.

## Router

Paste this on the router host as the user who will run the service.

```sh
(for tool in curl sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Install $tool first, then retry." >&2; exit 1; }; done; wbg_install=$(mktemp) && trap 'rm -f "$wbg_install"' EXIT && curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/bouldinnathan/Wobbegong/073a963641e0a206de2932c6aaa23e47134d2be8/packaging/wobbegong-secure-linux/install-release.sh -o "$wbg_install" && printf "%s  %s\n" 00c2f6cf703741f641e2bd16239106cdaec74e7bc8796b59bc13a6626122ba2b "$wbg_install" | sha256sum -c - && sh "$wbg_install" --router)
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

The service starts at boot. Automatic setup checks the selected network
interface again on startup and waits if no private address is available.
Existing installations keep their settings and identity. Restrict inbound
access to trusted LAN or VPN peers. The installer leaves firewall rules
unchanged. Account linking and credit are still planned.

Display your router's address and fingerprint to share with other users.

```sh
/usr/bin/wbg --data-dir "${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router" relay fingerprint
```

Run `systemctl --user status wobbegong-router.service` for service health.
See the [Linux guide](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md)
for startup, pairing and upgrade details.

## Updates

If you installed from the former release repository, rerun the command for
your install type once to switch your package feed to this repository.

Choose automatic updates when you install. Ubuntu and Debian add the
Wobbegong feed to `unattended-upgrades`. Arch and Manjaro schedule
`pacman -Syu` at about 04:00 local time when enabled. That upgrades the
**entire host**.
Running Wobbegong processes use the new files on their next restart.
Close and reopen the desktop app from the menu. For an installed service,
run `systemctl --user daemon-reload` and then restart the service you use
with `systemctl --user restart wobbegong-headless.service` or
`systemctl --user restart wobbegong-router.service`. Unlock the headless
vault again. Verify the installed client with `/usr/bin/wobbegong --version`.

| OS or install type | Download | Install | Update |
| --- | --- | --- | --- |
| Ubuntu 24.04 or Debian 13, x86-64 | Included in the command | [Desktop](#wobbegong), [headless](#headless-client) or [router](#router) | `sudo apt-get update && sudo apt-get install --only-upgrade wobbegong` |
| Arch or Manjaro, x86-64 | Included in the command | [Desktop](#wobbegong), [headless](#headless-client) or [router](#router) | `sudo pacman -Syu` |

Ubuntu and Debian manual update.

```sh
sudo apt-get update && sudo apt-get install --only-upgrade wobbegong
```

Arch and Manjaro manual update.

```sh
sudo pacman -Syu
```

Disable Wobbegong's automatic update setting on Ubuntu or Debian with
`sudo rm -f /etc/apt/apt.conf.d/52wobbegong-updates`. On Arch or Manjaro, run
`sudo systemctl disable --now wobbegong-arch-updates.timer`.

[Official release downloads](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.2)
· [Source and binary terms](LICENSE_POLICY.md)

## Removal

Close the desktop app. If you enabled a service, stop it first with
`systemctl --user disable --now wobbegong-headless.service` or
`systemctl --user disable --now wobbegong-router.service`. Disable the
Wobbegong update setting above if you enabled it. Use
`sudo apt-get remove wobbegong` on Ubuntu or Debian, or
`sudo pacman -R wobbegong` on Arch or Manjaro. Keep your vault, node
identity and configuration for reinstallation. These commands leave the
signed package feed configured.

## Development and private testing

To try the connection flow from a development checkout with the
[Linux build prerequisites](#linux-source-build-requirements), run this in
the repository root. Close any running instance first. This example uses a
separate profile so your existing account stays untouched.

```sh
cargo run --locked -p wbg-daemon --bin wobbegong -- --profile preview --allow-pinned-remote-relays
```

Leave the host blank. After you unlock, **Review nearby router** lets you
check a local router’s fingerprint with its operator and choose **Trust and
connect**. You can also enter a host under **Mesh**. Wobbegong reconnects to
approved routers automatically. A first router can run on its own.

This development build adds [automatic connections and privacy settings](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#automatic-connections-in-development).
The published v0.1.2 packages still require a host on first use. There is
currently no public list of recommended routers.

The commands below are for private test packages and source builds.

**First install with a Linux test invitation**

Paste the single command in your private testing invitation. It uses `curl` to
download the prebuilt package, checks that it matches the invitation, and opens
Wobbegong after installing it. Use the browser code it prints to finish setup.
[Prepare a private install invitation](packaging/wobbegong-secure-linux/README.md#prepare-a-one-command-linux-install-invitation)

**From an extracted, verified Linux release**

```sh
./install.sh --desktop
```

**From an extracted, verified Windows release in PowerShell**

```powershell
.\install.ps1 -Desktop
```

Paste the one-use browser code shown in your terminal. Use the suggested name
or edit it, then set a vault passphrase. Existing users unlock their vault.

If the launcher needs a fresh browser code, open another terminal under the
same user and run this on Linux.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" ui access-code
```

Open the printed URL if needed and paste the one-use code into **Browser access
code**. Green **Vault files found** means you can unlock your account. Choose
**New account** to start fresh and leave the relay blank.

[Verify a package](#verify-a-privately-distributed-test-package)
· [Windows install](packaging/wobbegong-secure-windows/INSTALL.md#install-from-a-signed-zip)
· [Run a private router](#run-a-private-router)
· [Linux release packaging](packaging/wobbegong-secure-linux/RELEASE.md)

To reinstall, stop Wobbegong and run the installer from your updated checkout
or release.

## Get the source

With the [Linux build tools](#linux-source-build-requirements),
paste one of these commands where you want the `Wobbegong` folder. It creates the
folder, clones the project, builds Wobbegong, and opens it.

**GitHub HTTPS**

```sh
git clone --branch dev --single-branch https://github.com/bouldinnathan/Wobbegong.git Wobbegong && cd Wobbegong && python3 -B scripts/install_linux.py --desktop
```

**GitLab SSH**

```sh
printf 'GitLab SSH clone URL: ' && IFS= read -r wbg_gitlab_url && git clone --branch dev --single-branch -- "$wbg_gitlab_url" Wobbegong && cd Wobbegong && python3 -B scripts/install_linux.py --desktop
```

From an existing Linux checkout, paste this.

```sh
python3 -B scripts/install_linux.py --desktop
```

The quick start uses `dev` on [GitHub](https://github.com/bouldinnathan/Wobbegong/tree/dev)
or your GitLab checkout. To update and reopen Wobbegong, stop the app and paste
this from the checkout.

```sh
git fetch origin dev && git switch --detach FETCH_HEAD && python3 -B scripts/install_linux.py --desktop
```

Approved source bundles with the secure app use the same install block. For internal testing, the [private Linux package builder](packaging/wobbegong-secure-linux/README.md) makes an unsigned archive. Invited testing and distribution follow the [license policy](LICENSE_POLICY.md).

### Linux source build requirements

For a source build you need Git, Python 3.10 or newer, Cargo, a C compiler,
`make`, and Perl. `pkg-config` is useful when available. The managed installer uses
`flock` from util-linux. When [Rustup](https://rustup.rs/) is installed, the
installer uses the checkout’s Rust toolchain even if system Cargo comes first on
`PATH`. With system Cargo alone, use Rust 1.91 or newer.

For a device-bound test profile on Linux, use the [native account setup](docs/NATIVE_PROFILE_LAUNCHER.md#create-the-first-device-in-a-new-native-profile).

## Run a private router

The router installer enables an account-free service on a Linux machine with
systemd. Use the exact copy-and-paste command supplied by your private test
network operator. It includes the listen address assigned to your machine and
the approved bootstrap relay's public-key pin. This is the command format.

```text
./install.sh --router LOCAL_LISTEN_IP:PORT APPROVED_RELAY:PORT#PUBLIC_KEY
```

Run it from the extracted, verified release as a non-root user. The installer
enables the systemd user manager at boot through `loginctl enable-linger`.
Your system may require administrator authorization for that step. The router
keeps its keys and opaque relay state in a separate directory and reconnects
to the pinned relay on its own. It admits up to 1 MiB of forwarded envelopes
per second and sets a 64 MiB attachment block quota. Use a reachable address
on the approved test network. From a trusted checkout, the package verifier
offers `--install-router LISTEN PIN` for signed archives and accepts `--launch`
to open the desktop app after the router starts.

```sh
systemctl --user status wobbegong-router.service
"$HOME/.local/wobbegong-router/bin/wbg" --data-dir "${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router" status
```

To stop the router and turn off its boot startup, paste this.

```sh
systemctl --user disable --now wobbegong-router.service
```

The private router can help while it is unclaimed. Its local status includes
its generated name and the number of envelopes accepted for forwarding since
startup. Account linking and independently verified contribution history are
planned separately.

## Run headless with the same account

For Windows, choose **H** in the signed ZIP installer and pair the browser
with the same vault. [Windows headless setup](packaging/wobbegong-secure-windows/INSTALL.md#install-and-run-headless)

After either Linux install above, stop the desktop launcher with **Ctrl+C**.
Start the installed programs headless with the same vault.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wobbegong" --offline --no-open --ui-port 0
```

Keep that terminal running. In a second terminal under the same user, print
the browser URL and a code.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" ui url &&
  "$HOME/.local/wobbegong-secure-private/bin/wbg" ui access-code
```

Open the URL on the first line. Paste the second line into **Browser access
code**. Each code works once within five minutes. Then unlock your vault or
create a new account. An existing vault connects the desktop and headless
sessions to the same identity. **Ctrl+C** in the headless terminal stops it.
If the browser is on another machine, [open the UI over SSH](#open-the-headless-ui-over-ssh).

Wobbegong listens on loopback in ordinary builds. Separate headless node
enrollment and service credit are planned. Running a node currently earns
no credit.
[Alpha network and local security boundaries](docs/ALPHA_SECURITY_BOUNDARIES.md)

[Install the native Linux recovery tools](docs/NATIVE_DEVICE_RECOVERY.md) for
device-bound test profiles. [Recover an account in the desktop window](docs/NATIVE_DEVICE_RECOVERY.md#recover-an-account-in-the-desktop-window)
or run paired revocation delivery as a [Linux user service](docs/NATIVE_DEVICE_RECOVERY.md#run-the-paired-recovery-path-as-a-linux-user-service).

### Keep the headless client running without a terminal

On Linux with a systemd user session, stop the foreground app first. Run
this from a trusted checkout to install the programs and enable the service
at login.

```sh
python3 -B scripts/install_linux.py --headless-service
```

From an extracted test archive, use this command.

```sh
./install.sh --headless-service
```

On the first service install, the installer remembers an existing vault
selected by the launcher's normal discovery. It prints the browser address
and the command to issue an access code. Pair the browser and unlock your
account. The vault starts locked after each restart.
[Install a signed archive as a user service](#install-a-signed-archive-as-a-user-service)

For an existing named profile or moved vault, run this from the checkout and
enter the absolute path to the folder containing the vault files.

```sh
(
  set -eu
  printf '%s' 'Existing vault folder: '
  IFS= read -r wbg_vault_dir
  python3 -B scripts/install_linux.py --headless-service --data-dir "$wbg_vault_dir"
)
```

Archive installs accept the same option on `./install.sh --headless-service`.
The service remembers the selected vault across reinstalls. Use the printed
commands with `--service-vault` to get its address and access code.
The installer can also upgrade a service created by the earlier README
command. Manage custom service units separately.
Use `systemctl --user disable --now wobbegong-headless.service` before
switching back to the desktop.
The [Linux service instructions](packaging/wobbegong-secure-linux/INSTALL.md#run-as-a-linux-user-service)
cover archive installs, startup troubleshooting, custom vault paths, saved
relay reconnection, and startup before login.
To remove the service and its programs, use
`python3 -B scripts/install_linux.py --uninstall-service` from the checkout
or `./install.sh --uninstall-service` from the extracted archive. Use
`--uninstall` to remove the programs from a desktop-only install. Both
removal commands keep your vault.
[Linux removal instructions](packaging/wobbegong-secure-linux/INSTALL.md#change-the-install-path-or-uninstall)

### Use a different vault or manage headless access

If you use a named desktop profile, pass the same name to the headless
launcher and the CLI. For a profile called `work`, stop the desktop app and
start it headless with this command.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wobbegong" --profile work --offline --no-open --ui-port 0
```

In a second terminal, check the profile and issue its browser pairing code.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" --profile work status &&
  "$HOME/.local/wobbegong-secure-private/bin/wbg" --profile work ui access-code
```

For a vault at a custom path, use `--data-dir` with the same directory on the
launcher and CLI. Wobbegong allows one running daemon per vault directory.
For a daemon with no web listener, use the installed `wbgd --offline` with
that same vault option after stopping the launcher.
The separate Python gateway is for local testing on a trusted workstation.
[Secure client guide](clients/wobbegong-secure/README.md)

Choose **Disconnect this browser** on the locked screen or in **Account and Vault**
to end that browser's session. In a terminal with the managed Linux install,
paste this to use the short commands below.

```sh
export PATH="$HOME/.local/wobbegong-secure-private/bin:$PATH"
```

Use the same vault options on each command.

| Command | What it does |
| --- | --- |
| `wbg status` | Show which vault is open. |
| `wbg account lock` | Lock the vault and clear decrypted views and drafts. Browsers stay paired. |
| `wbg ui cancel-code` | Cancel an unused pairing code. |
| `wbg ui sessions` | List sessions. Match the ID to **Browser session** in the app. |
| `wbg ui revoke-session ID` | Disconnect the chosen browser. |
| `wbg ui revoke-access` | Disconnect all paired browsers and cancel unused codes. |

### Create or unlock from the terminal

With the launcher or daemon running, open a second interactive terminal.
Unlock an existing account with this command. Input stays hidden.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" account unlock
```

For a fresh vault, use this command instead and enter the new passphrase twice.
Choose a passphrase of at least eight characters.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" account create --alias reef-operator
```

For automation, add `--passphrase-stdin` and pipe the passphrase from your
secret manager.

To send a DM from the terminal and retry safely if the response goes missing,
use `wbg dm send-once` with a saved send ID and the message on standard input.
[Terminal DM instructions](docs/PRIVATE_ALPHA_PLAN.md#retry-a-dm-from-the-terminal)

### Open the headless UI over SSH

On an authorized Linux test host with no browser, run the headless block over
SSH. Keep it running. On the host, use the same vault options to get its
browser port and a pairing code. If the installer saved a service vault,
add `--service-vault` before `ui` in both commands.

```sh
"$HOME/.local/wobbegong-secure-private/bin/wbg" ui url --port &&
  "$HOME/.local/wobbegong-secure-private/bin/wbg" ui access-code
```

On your workstation, paste this into a second terminal and enter the SSH
login and port.

```sh
(
  set -eu
  printf '%s' 'SSH login (user@host): '
  IFS= read -r wbg_ssh_target
  printf '%s' 'Browser port on the headless host: '
  IFS= read -r wbg_remote_port
  case "$wbg_remote_port" in
    ''|*[!0-9]*) printf '%s\n' 'Enter the numeric port only.' >&2; exit 2 ;;
  esac
  exec ssh -NT -o ExitOnForwardFailure=yes \
    -L "127.0.0.1:28420:127.0.0.1:$wbg_remote_port" -- "$wbg_ssh_target"
)
```

Leave the tunnel running and open `http://127.0.0.1:28420/` in your workstation browser. Paste the pairing code, then create or unlock the account. Attachments open in the workstation browser. **Keep offline** saves the encrypted copy on the test host. Account migration between machines still needs the planned recovery flow.

If headless startup finds multiple vaults, run `wbg vault list` on that host.
Use the chosen `--profile NAME` or `--data-dir DIR` on both the launcher and
the `wbg ui access-code` command.

### Account control and contribution credit

The vault links the desktop and headless sessions to the same local identity. The CLI uses a private control file in the vault directory. Keep that directory on a machine you trust. The ordinary build uses loopback only. A publicly reachable relay and separate VPS enrollment both need further development and review. Running a node today earns no service credit.

When you choose a relay in the app or via `wbg peers connect`, Wobbegong
saves the relay's public key and uses it to reconnect after restarting and
unlocking the vault. Automatic connections to saved addresses require an
unlocked vault even if another relay or a contact advertises them. Entering
the address again keeps the saved key. If the
operator has changed the key, confirm the full `host:port#key` with them and
enter it in the relay form or pass it to `wbg peers connect`. Use `--offline`
to skip startup connections and relay discovery. You can still connect to a
relay explicitly, including when the packaged Linux service starts in offline
mode. If an invite needs a new relay, get its pinned address from the sender
and connect to it before accepting.

To reconnect to saved relays after unlock with additional relay discovery
turned off, start `wobbegong --no-relay-discovery` or `wbgd --no-relay-discovery`.
Relay addresses explicitly supplied at startup and manual connections still
work. [Linux user service setting](packaging/wobbegong-secure-linux/INSTALL.md#run-as-a-linux-user-service)

Use `wbg status` or open the mesh dialog to see the primary relay, connected
standbys, and unavailable endpoints. Saved relay addresses stay visible when
their connection is unavailable. The status also shows the saved reconnect
and additional discovery settings.
With the vault unlocked, choose **Reconnect saved relay** on an unavailable
entry. On a headless host, run `wbg peers reconnect 'HOST:PORT#KEY'` with its
exact `saved_spec` from `wbg status`. A working primary stays in use.

Choose **Make primary** on a connected standby to switch routes for this
run. The previous relay stays connected, and the selected home address and
saved relay pins stay in place. For a headless client, paste this and enter
the standby's `prefer_spec` from `wbg status`.

```sh
(
  printf '%s' 'Connected standby (HOST:PORT#KEY): '
  IFS= read -r wbg_standby
  wbg peers prefer "$wbg_standby"
)
```

Use **Mesh → Save for reconnect** to keep a discovered relay for future
sessions. Compare its key with the operator and confirm the save. Headless
clients can read the connected relay's `save_spec` from `wbg status`, then
run `wbg peers save 'HOST:PORT#KEY'` with that reviewed value.

Equivalent numeric addresses share the same saved key, including compressed
and expanded IPv6 and IPv4-mapped spellings.
Each vault can save up to 16 relay addresses. When all slots are used,
open **Mesh → Remove saved relay** on an old entry to free a slot. The CLI
command is `wbg peers forget 'HOST:PORT#KEY'` using its exact `saved_spec`
from `wbg status`.

If a manual selection reports that it could not save the relay key, check
that the vault directory is writable, then select the relay again.

If **Mesh** or `wbg status` reports unavailable saved relay keys, restore
`relays.json` in the selected vault directory from a trusted copy. Wobbegong
keeps existing authenticated connections and pauses new outgoing connections
while it cannot read and validate the saved keys.

The default 256 MiB cap applies to the node's encrypted blocks. Open
**Account and Vault** to see used bytes and the configured limit. Headless
operators can read `media_storage` in `wbg status`. Save a cap for the
selected vault and apply it without a restart.

```sh
wbg media limit 512 && wbg media limit apply
```

Add `--service-vault` after `wbg` in both commands when the installed
service uses a saved vault selection.
[Change or reset the media limit](docs/MEDIA.md#change-the-media-limit)

A new attachment must fit as a whole. Existing blocks remain
readable if you lower the limit, and a received attachment can still open
for the current session when an offline copy cannot be saved. Copying an
attachment to another DM reserves its local space before fetching from a
relay. Text history
and SQLite overhead are separate from the block quota.

Nodes started with `wbgd --relay` can accept opaque replicas from their
connected peers, subject to the local block quota. A relay reserves room for
the whole encrypted attachment and commits it once all chunks arrive. Pending
reservations appear in **Account and Vault** and under `media_storage` in
`wbg status`. Available bytes subtract both stored ciphertext and pending
reservations. On a node that also runs a client, new local attachments must
fit in that available space. At the limit, relays refuse new files that
cannot fit. The composer distinguishes this from having no relay connected
or receiving no confirmation.

For a node that also stores your attachments, add
`--relay-local-reserve-mib 64` to its `wbgd --relay` command. New relay
uploads must leave that much free for local writes. See both amounts in
`wbg status`. [Relay reserve setup](docs/MEDIA.md#reserve-local-space-on-a-relay)

Add `--relay-retention-hours 24` to your `wbgd --relay` command to make
new copies expire 24 hours after the relay finishes storing them. An expired
relay copy stops serving and frees space in the relay's encrypted block
quota when cleaned up. An upload blocked by the quota triggers a bounded
expiry cleanup pass before the relay refuses it. `wbg status` shows expired
bytes still held and the next scheduled relay expiry. On the relay host,
`wbg media reclaim-expired-relay --consent` runs one cleanup batch of up to
32 expired copies and reports the freed quota. Earlier copies keep their
original retention. Senders need a build
that accepts expiring copies to upload to a relay using this option.
The composer and restore confirmation show the earliest deadline reported
by the responding relays. Keep a device copy if you want to replay the
attachment offline.

After sending, use **Relay copy → Restore relay copy** on the DM attachment
when a relay has room. The action uses the complete encrypted copy stored
on this device. Headless restore reports how many relays it tried, how many
confirmed the copy, and how many reported insufficient space.

The planned contribution flow gives a VPS its own limited, revocable credential linked to your resource account. Your messaging and recovery keys stay on your devices. Credit is tied to useful service that someone can independently verify. Storage accounting includes actual retention, redundancy, and repair. [Community storage and VPS plan](docs/DISCORD_COMMUNITY_BETA_PLAN.md#later-shared-storage-reciprocity-and-vps-nodes) · [Cooperative capacity](docs/COOPERATIVE_CAPACITY.md)

## Rebuild test packages

On x86-64 Linux with Python 3.11 or newer, Rustup, and the source build
prerequisites above, run one of these commands from a clean committed checkout:

```sh
python3 scripts/build_package.py linux
python3 scripts/build_package.py native-profile
python3 scripts/build_package.py linux-arm64
python3 scripts/build_package.py debian
python3 scripts/build_package.py arch
python3 scripts/build_package.py windows
python3 scripts/build_package.py android
python3 scripts/build_package.py all
```

To build Linux and Windows together under one manifest, paste this command.

```sh
python3 scripts/build_package.py linux windows
```

List the targets you need in the same command. The output is published after
all selected packages and their inventories are ready. If the build fails,
you can retry with the same explicit `--output-dir`.

The Linux build produces a `.tar.gz` with desktop and headless binaries for
the build host. Use `linux-arm64` for an ARM64 archive. On an x86-64 host it
uses an ARM64 C compiler, binutils, and target glibc development files.
[Linux archive build setup](packaging/wobbegong-secure-linux/README.md)
The separate `native-profile` archive contains eight opt-in device-bound
profile and private recovery programs for the build host. It installs into a
different prefix and does not replace the ordinary WBG0 client. Build both
archives from the same clean commit and collect their inventories into one
manifest before signing the candidate.
[Paired Linux build and install](packaging/wobbegong-secure-linux/README.md#paired-native-profile-candidate)
The Debian and Arch builds produce an amd64 `.deb` and x86-64
`.pkg.tar.zst`, respectively. Both include a desktop menu entry and an opt-in
systemd user service. [Debian guide](packaging/wobbegong-secure-linux/DEBIAN.md) ·
[Arch guide](packaging/wobbegong-secure-linux/ARCH.md)
The Windows build produces an unsigned x64 ZIP with the same three executables
and a [per-user PowerShell installer](packaging/wobbegong-secure-windows/INSTALL.md).
Its first rebuild downloads and verifies the pinned LLVM-MinGW compiler.
From the extracted Windows ZIP, run
`powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\install.ps1 -Headless`
to install and start the headless loopback client. Get a browser access code
from the installed CLI before opening the vault.
For Android or `all`, prepare the SDK and JDK in the
[Android guide](clients/wobbegong-android/README.md). Set `ANDROID_HOME` or pass
`--sdk` if the SDK is in a custom directory. The local `all` command builds
the Linux archive, Windows ZIP, and Android APK. Add `linux-arm64`, `debian`,
or `arch` to an explicit target list when their build tools are available.

Each run prints a fresh output directory under `target/test-packages/`.
Each package has a `.cdx.json` CycloneDX inventory beside it. The manifest
records checksums for both files. The inventory lists Cargo packages observed
in the build, checksums for packaged files and embedded browser assets, and
the shared-library names declared by the binaries. Linux packaging uses
`readelf` from binutils. The Windows and Android readers come with their
toolchains.
The packagers check that the desktop launcher or Android engine contains the
UI assets from the current checkout.

To identify an installed build, open **Account and Vault** and select the
build label to copy its full source commit. `wbg status` reports the running
daemon's `build_version` and `build_source_commit`. The desktop commands
also show their own build with `--version`. Test packages and managed installs
from a clean Git checkout include a source commit.

The **Internal test packages** GitHub workflow on `testing` rebuilds all five
formats when package inputs change. Private runs publish one download per
format, each with its own manifest. Windows smoke testing depends on the
Windows build, so it can run while the Android SDK and APK build. The Linux
archive and Windows ZIP checks install and reinstall the client and reopen
a temporary vault. The Debian and Arch checks extract the package, start its
launcher and CLI, and reopen the same temporary vault through the standalone
daemon. [Package workflow](.github/workflows/test-packages.yml)
A [CircleCI Free configuration](.circleci/config.yml) also defines a focused
development gate and a paired Linux archive build on `testing`. Its outputs
remain unsigned until the publisher reviews and signs the combined manifest.
A test tag on a `testing` commit requests the separate Ubuntu ARM64 build
and smoke check. [ARM64 test trigger](packaging/wobbegong-secure-linux/README.md#linux-arm64-test-package)
The desktop packages use the default loopback-only transport settings.

Use `python3 scripts/build_package.py collect` to combine trusted build
outputs from separate hosts into one unsigned manifest for the same commit.
[Collection and signing instructions](docs/TESTING.md#sign-and-verify-a-private-test-package)

To run the same smoke check locally, extract a test package from your trusted
build and pass its top-level directory and source commit to
`scripts/smoke_desktop_package.py`. The script needs Python 3.11 or newer and
the matching desktop OS.

### Verify a privately distributed test package

The publisher has to supply a signed manifest for your approved package.
Obtain the publisher's OpenSSH Ed25519 public key and the expected full Git
commit through your trusted contact. Keep the manifest and its `.sig` next
to the download. Save the independently obtained key as
`$HOME/.config/wobbegong/test-package-publisher.pub`.
If your trusted contact supplies a local KRL without a signed policy, save it as
`$HOME/.config/wobbegong/test-package-revocations.krl` before verifying or
installing. The verifier uses the list beside your pinned key automatically.
For a key change, get the updated list and replacement public key through
your trusted contact. [Publisher key rotation instructions](docs/TESTING.md#rotate-a-private-test-publisher-key)

For first-time enrollment, get the initial revocation policy through your
trusted contact. Keep the downloaded `test-package-revocations.krl` and its
`.sig` together. From your trusted Linux checkout, run this before verifying
or installing the package.

```sh
(
  set -eu
  printf '%s' 'Independently obtained initial policy path: '
  IFS= read -r wbg_policy
  printf '%s' 'Downloaded signed revocation list path: '
  IFS= read -r wbg_krl
  python3 scripts/package_manifest.py --enroll-revocations \
    --policy "$wbg_policy" --public-key "$HOME/.config/wobbegong/test-package-publisher.pub" -- "$wbg_krl"
)
```

For an existing enrollment, accept a fresh signed list before installing.

```sh
(
  set -eu
  printf '%s' 'Downloaded signed revocation list path: '
  IFS= read -r wbg_krl
  python3 scripts/package_manifest.py --update-revocations \
    --public-key "$HOME/.config/wobbegong/test-package-publisher.pub" -- "$wbg_krl"
)
```

Keep the installed policy file across updates. Enrollment saves it beside the
pinned publisher key after verifying the first list. Updates verify each new
list and raise the minimum accepted version in that file.
[Signed revocation setup](docs/TESTING.md#require-signed-revocation-lists)

If your trusted contact supplied a GitHub release tag and package filename,
use the authenticated GitHub CLI to fetch and verify that package. Paste this
from your trusted checkout and enter the details your contact gave you.

```sh
(
  set -eu
  printf '%s' 'Approved release tag: '
  IFS= read -r wbg_tag
  printf '%s' 'Exact package filename: '
  IFS= read -r wbg_asset
  printf '%s' 'Approved full Git commit: '
  IFS= read -r wbg_commit
  mkdir -p "$HOME/Downloads"
  python3 scripts/fetch_test_package.py "$wbg_tag" "$wbg_asset" \
    --commit "$wbg_commit" --public-key "$HOME/.config/wobbegong/test-package-publisher.pub" \
    --output-dir "$HOME/Downloads/Wobbegong-$wbg_asset"
)
```

The command prints the verified package path. Use it in the install command
for your platform. Installation verifies the package again.

On Linux, stop the running app before upgrading. From a trusted checkout,
paste this block and enter the downloaded `.tar.gz` path and approved commit.
The command installs the verified package and starts the desktop app.

```sh
(
  set -eu
  printf '%s' 'Downloaded Linux archive path: '
  IFS= read -r wbg_package
  printf '%s' 'Approved full Git commit: '
  IFS= read -r wbg_commit
  python3 scripts/package_manifest.py --install-linux --launch \
    --public-key "$HOME/.config/wobbegong/test-package-publisher.pub" \
    --commit "$wbg_commit" "$wbg_package"
)
```

Use Python 3.11 or newer and the system OpenSSH client. For verification
without installation, set `WBG_PACKAGE` and `WBG_EXPECTED_COMMIT` and run
the following command.

```sh
python3 scripts/package_manifest.py \
  --public-key "$HOME/.config/wobbegong/test-package-publisher.pub" \
  --commit "${WBG_EXPECTED_COMMIT:?Set the expected full Git commit}" \
  "${WBG_PACKAGE:?Set the downloaded package path}"
```

The Windows installer verifies the ZIP and installs from that verified copy.
[Windows install commands](packaging/wobbegong-secure-windows/INSTALL.md#install-from-a-signed-zip)

CI builds include an unsigned manifest. [Publisher steps](docs/TESTING.md#sign-and-verify-a-private-test-package)

#### Install a signed Debian or Arch package

On x86-64 Debian or Arch Linux, stop any running Wobbegong desktop or headless
process. Keep the `.deb` or `.pkg.tar.zst`, signed manifest, and signature
together. From your trusted checkout, paste this block and enter the package
path and approved commit. The verifier checks the publisher and stages the
verified bytes before requesting administrator access for APT or pacman.

```sh
(
  set -eu
  printf '%s' 'Downloaded Debian or Arch package path: '
  IFS= read -r wbg_package
  printf '%s' 'Approved full Git commit: '
  IFS= read -r wbg_commit
  python3 scripts/package_manifest.py --install-linux-native \
    --public-key "$HOME/.config/wobbegong/test-package-publisher.pub" \
    --commit "$wbg_commit" -- "$wbg_package"
)
```

Open **Wobbegong Secure Test** from the application menu. If you use the
packaged headless service, start it again after the upgrade.
[Debian headless setup](packaging/wobbegong-secure-linux/DEBIAN.md#run-headless) · [Arch headless setup](packaging/wobbegong-secure-linux/ARCH.md#run-headless)

#### Install a signed archive as a user service

Use the same publisher key and signed manifest described above. On Linux with
a systemd user session, stop any foreground Wobbegong app using the vault,
then paste this from a trusted checkout.

```sh
(
  set -eu
  printf '%s' 'Downloaded Linux archive path: '
  IFS= read -r wbg_package
  printf '%s' 'Approved full Git commit: '
  IFS= read -r wbg_commit
  printf '%s' 'Existing vault folder (Enter for the current service settings): '
  IFS= read -r wbg_vault_dir
  if [ -n "$wbg_vault_dir" ]; then
    set -- --data-dir "$wbg_vault_dir"
  else
    set --
  fi
  python3 scripts/package_manifest.py --install-linux-service "$@" \
    --public-key "$HOME/.config/wobbegong/test-package-publisher.pub" \
    --commit "$wbg_commit" -- "$wbg_package"
)
```

Open the browser address printed by the installer. If it prints a command
instead, run that command on the service machine to get the address. Run the
printed access-code command there, pair the browser, then unlock your vault.

## Find your vault after reinstall

The desktop launcher, daemon, and CLI look in the `wobbegong-secure` and
`wobbegong` folders under `$XDG_DATA_HOME` and `~/.local/share` on Linux.
On Windows they also check `%LOCALAPPDATA%\Wobbegong`. If the default vault
is missing or incomplete, Wobbegong also checks existing named profiles.
A green notice means the files look like a vault. Enter your passphrase to
authenticate the database and check that it contains Wobbegong's account
schema. An incomplete file pair, a database cut off mid-page, or a
plaintext database shows a red notice before unlock.
If you restored the files to the folder Wobbegong is already using, choose
**Check vault files again** on the login screen. To use a different folder,
restart Wobbegong and select it.

If the database or salt is a symbolic link, select the folder containing the
original pair. On Unix, a hard-linked database also shows a red notice. Use
the actual vault folder or a link to that entire folder so the database, its
companion files, and the daemon lock stay together.

On a Linux desktop with Zenity installed, ordinary startup offers **Find an
existing vault** when the vault in the usual folders is missing or invalid.
Choose **Continue to the login screen** to create an account from an empty
folder or see the vault status. Wobbegong opens the picker directly when
more than one folder matches or the remembered vault is unavailable.
To open the picker on demand, use
**Choose existing vault** from the Debian or Arch app menu actions, or run
the installed launcher with `--choose-vault`.

```sh
if [ -x "$HOME/.local/wobbegong-secure-private/bin/wobbegong" ]; then
  "$HOME/.local/wobbegong-secure-private/bin/wobbegong" --offline --choose-vault
elif command -v wobbegong >/dev/null 2>&1; then
  wobbegong --offline --choose-vault
else
  "$HOME/.local/bin/wobbegong" --offline --choose-vault
fi
```

On a Windows desktop with Windows PowerShell available, start `wobbegong.exe`
to get the same search when no vault is found or when startup needs a choice.
To open the picker directly, run this from the extracted ZIP's root.

```powershell
.\bin\wobbegong.exe --offline --choose-vault
```

Choose a listed vault or use **Browse for a folder**. If no vaults are listed,
the folder picker opens directly. Choose the directory containing your
existing `vault.db` and `vault.salt`, or an old install or archive folder
that might contain it. The picker reports an unreadable folder, an incomplete
search, and invalid vault files separately. If it skips folders, try a narrower
search or check folder access. Select a vault and choose whether to remember it
or open it once. On Windows, choose **No** at the remember prompt to open it once.
A remembered vault becomes the default for desktop and headless launches
under your OS account. Enter your passphrase on the locked login screen.

If the login screen shows a red notice, list the known locations and their
file status from a terminal. This block works with the default Linux source
or archive install.

```sh
if [ -x "$HOME/.local/wobbegong-secure-private/bin/wbg" ]; then
  "$HOME/.local/wobbegong-secure-private/bin/wbg" vault list
elif command -v wbg >/dev/null 2>&1; then
  wbg vault list
else
  "$HOME/.local/bin/wbg" vault list
fi
```

On Windows, run `.\wbg.exe vault list` from the installed build directory or
`.\bin\wbg.exe vault list` from the extracted ZIP's root.
The command checks the files without starting the daemon or opening the vault.
It lists named profiles even when a default vault exists. Run it from the old
working directory to find a vault in a legacy `.wbgd-data` or `.wobbegong-data`
folder there. Restart the desktop or headless daemon with `--data-dir` and the
folder you want. Use the folder
containing both `vault.db` and its matching `vault.salt`. To check a specific
folder before restarting, run `wbg --data-dir "/path/to/vault" vault list`.
Use `wbg vault list --selected` to see the folder and file status the
launcher would use with the same options.
To look for a vault inside a folder you choose, run
`wbg vault list --under "/path/to/old-install"`. This reads candidate files
without unlocking them. It searches the chosen folder and up to four levels
below it, skips linked subfolders, and checks at most 512 folders and 4,096
directory entries. If `scan_complete` is false, search a narrower folder or
check access to its subfolders.
When you know the profile name, `--profile NAME` selects it under the
available roots. Setting `WBG_DATA_DIR` makes the launcher use that base
folder and its `profiles` subdirectory.

After finding a vault outside the standard folders, remember its location
for future launches. Replace `/path/to/vault` with the folder that contains
your original `vault.db` and `vault.salt`, then run these commands on the
machine hosting the vault.

```sh
wbg vault remember "/path/to/vault"
wobbegong --offline
```

The setting is local to your OS account and persists across reinstalls that
keep your configuration. The vault still requires its passphrase. If a drive
is disconnected or the folder moves, the desktop picker can select the
new folder. If selection remains unresolved, desktop and headless startup
report the problem and exit before opening a browser listener. Reconnect the
drive and restart, run `wbg vault remember`
again with the new folder, or run `wbg vault forget` to resume ordinary
discovery. An explicit `--data-dir`, `--profile`, `WBG_DATA_DIR`, or Linux user
service vault takes precedence.

## What Wobbegong is for

- **Keep control of your identity and conversations.** The goal is encrypted direct messages, communities, files, voice, and screen sharing with independently operated infrastructure. Relays carry ciphertext. A relay should be replaceable without taking your identity with it.
- **Keep useful conversations and files available.** The immediate priorities are verified invites, honest delivery receipts, offline delivery after restart, and safe recovery. The media design lets people reuse authorized encrypted copies and avoid calling the original provider on every view. Availability depends on who still holds a copy. [Media roadmap](docs/ROADMAP.md#media-reuse-and-provider-contact)
- **Let communities share useful resources by choice.** The long-term design lets volunteers offer bounded storage, relay bandwidth, or separately reviewed compute. Providers can withdraw. Empty disk and idle servers earn nothing, and basic messaging is available without contributing. Durable personal storage has a separate reciprocity design. Markets, payments, and external compute remain disabled. [Vision](docs/VISION.md) · [Capacity design](docs/COOPERATIVE_CAPACITY.md)
- **Ship in stages.** Linux v0.1.0 is the first public release. Production security review remains open. The platform plan prioritizes GrapheneOS without required Google services, then broader Android and Apple platforms. [Delivery plan](docs/PROJECT_PLAN.md) · [Platform order](docs/PLATFORM_SUPPORT.md)

The crypto-economic moratorium and workload-safety moratorium are independent. The first keeps any live market or rewards disabled. The second keeps anonymous job intake and arbitrary external workloads disabled. [Capacity design](docs/COOPERATIVE_CAPACITY.md) · [Compute policy](docs/COMPUTE.md)

## Documentation map

- [Current progress](docs/PROJECT_TRACKER.md) and [roadmap](docs/ROADMAP.md)
- [Secure client](clients/wobbegong-secure/README.md) and [protocol](docs/WBG_E2E_SPEC.md)
- [Build and install the internal Android test APK](clients/wobbegong-android/README.md)
- [Threat model](docs/THREAT_MODEL.md), [current limits](docs/LIMITATIONS.md), and [security reporting](SECURITY.md)
- [Operator design](docs/OPERATIONS.md), [imports](docs/IMPORTS.md), and [media](docs/MEDIA.md)
- [Full documentation index](docs/README.md) and [master design](MASTER_BUILD_PROMPT.md)

The separate [Wobbegong Local prototype](clients/wobbegong-local/README.md) runs on Python and stores plaintext. It has its own headless launcher and [private packaging fixtures](packaging/wobbegong-local-linux/README.md).

## Full developer verification

From the repository root, run the checks for the parts you changed. Use Python 3.10 or newer for the scripts.

```sh
python3 task.py
python3 task.py validate
python3 scripts/check_docs.py
cargo fmt --all -- --check
cargo test --locked -p wbg-crypto -p wbg-dht -p wbg-vault -p wbg-overlay -p wbg-daemon
python3 clients/wobbegong-secure/test_client_ui.py
```

The [testing guide](docs/TESTING.md) covers the four-node canary, browser test, and disposable VM setup. [Contributing](CONTRIBUTING.md) covers branches and review.
