# Host a headless client or router on Linux

Use a trusted x86-64 host running Ubuntu 24.04, Debian 13, Arch Linux or
Manjaro. Ubuntu 26.04 needs the [development installer](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md).
This guide uses the signed Linux packages. Wobbegong
is experimental. Avoid sensitive conversations.

On a NAS that supports virtual machines, create a Linux guest with its own
private network address and persistent virtual disk. For independent CPU,
memory and disk ceilings, give each role its own VM and set those limits
in the hypervisor. Keep live databases on a guest-local filesystem with
file locking. Avoid SMB or NFS mounts for live profiles. This VM setup
has yet to be verified on a NAS. There is no native NAS package.

## Stage a local Home Assistant router

This experimental app is for **x86-64 Home Assistant OS with Supervisor**.
Use a disposable instance on a trusted network. The app hosts a router
without a chat account. It cannot open a chat vault. A Supervisor install
and in-place upgrade still need a trial.

On an x86-64 Linux workstation, use a trusted development checkout with the
[source prerequisites](../DEVELOPMENT.md). Build the two programs together and
stage the local app in a new folder. This keeps personal router files,
credentials and the rest of the checkout out of the container build.

```sh
cargo build --release --locked -p wbg-daemon --bin wbg --bin wbgd &&
  python3 -B scripts/stage_home_assistant.py target/wobbegong_router
```

Copy the **contents** of `target/wobbegong_router` into
`local_apps/wobbegong_router` using the
[Home Assistant local app instructions](https://contributors.home-assistant.io/apps/first-app/).
Supervisor builds the image on the host. This requires internet access
to the Debian image and package repositories. Protect write access to
the share as carefully as the build machine.

Follow the [app setup guide](../packaging/home-assistant/router/DOCS.md).
On first start leave **Private network** off, then record the public
fingerprint in **Log**. To accept connections, restrict TCP 19410 to
trusted peers before publishing the port and enabling the private bridge.
The host port and automatic discovery are off by default. The app exposes
media, retention, forwarding and serving limits. For hard CPU, memory and
total disk ceilings, use a separately limited VM.

For an update, stop and back up the app first. From an updated trusted
checkout, rebuild the two programs above. Stage a new directory and specify
a higher app version if the template version has not changed.

```sh
python3 -B scripts/stage_home_assistant.py target/router-update --version 0.1.4-dev.2
```

Replace only the staged app files in the same `local_apps` folder.
Keep the app installed and retain its slug. Use **Check for updates**
and upgrade in place. Verify the same fingerprint and your configured limits.
Restore missing state from the complete backup with the original stopped.

## Choose a role

Sign in as a regular user with `sudo` and a working `systemctl --user`
session. Follow the [Linux package guide](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md).
Use separate logins if both roles share a host.

- **[Headless install command](../README.md#headless-client)** runs your
  chat account. Close any desktop using the same vault. On your workstation,
  open the SSH tunnel in that section. Keep both ends on loopback. As the
  service user, [get the URL and five-minute pairing code](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#pair-a-headless-client).
  Open `http://127.0.0.1:28421/` locally, pair, then create or unlock the
  vault. Never expose the browser port.
- **[Router install command](../README.md#router)** needs no account.
  Use the guest's LAN or VPN address. Restrict inbound **TCP 19410** to
  trusted peers at the guest and host firewalls. Leave the upstream blank
  for the first router. [Verify fingerprints](ROUTER_LINKS.md) before
  approving links. Keep router state separate from all client vaults.

## Set and check limits

The packaged router sets 25% of one CPU and 256 MiB of memory. To give
the headless service its own limits, run
`systemctl --user edit wobbegong-headless.service` as its owner. These
are example ceilings. Allow room for calls, media and imports.

```ini
[Service]
CPUQuota=50%
MemoryMax=1G
```

Apply changes at the next service restart. In the same terminal, set
`unit=wobbegong-headless.service` or `unit=wobbegong-router.service`.
Check the running unit's effective settings on a cgroup v2 host.

```sh
group=$(systemctl --user show "${unit:?Select a service first}" -p ControlGroup --value) &&
  test -n "$group" &&
  cat "/sys/fs/cgroup$group/cpu.max" "/sys/fs/cgroup$group/memory.max"
```

The first line shows CPU time and period. Half a CPU might read
`50000 100000`. The second shows bytes. Missing files or `max` mean
you should verify controller delegation or enforce limits in the VM.

Set a disk quota per login or cap each virtual disk. Leave room for
database writes, mailboxes and updates. The [client media limit](MEDIA.md#change-the-media-limit)
defaults to 256 MiB. The router defaults to 64 MiB of media and 24-hour
retention for new copies. Neither caps total disk use.

## Run a separate router in a rootless container

This experimental option uses the **installed** `/usr/bin/wbgd` with a new
profile. It does not install packages or change the packaged router unit.
Use a different port if that unit already listens on this address. You
need the signed Linux package, Python 3, a systemd user session, a recent
Bubblewrap with `--bind-fd`, `--ro-bind-fd` and `--disable-userns`, and
permission to create user namespaces. Leave system security settings intact
if preflight fails.

Run from a trusted development checkout as a regular user. For a local
trial use the command as written. To accept trusted LAN connections,
replace `127.0.0.1` with **this host's private IPv4 address** before the
first run. Restrict inbound TCP at the firewall. Discovery is off and
there is no upstream. Other devices need the address and fingerprint.

```sh
run_isolated_router() {
  systemd-run --user --collect --unit=wobbegong-isolated \
    -p KillMode=mixed -p NoNewPrivileges=yes -p CPUQuota=25% -p MemoryMax=256M \
    /usr/bin/python3 -I "$PWD/scripts/isolated_router.py" "$@"
}
run_isolated_router init 127.0.0.1 --port 19410 --media-mib 64 --hours 24
```

The transient unit starts asynchronously. Verify readiness and record the
fingerprint privately. Use the limits check above with
`unit=wobbegong-isolated.service`.

```sh
wbg --data-dir "$HOME/.local/state/wobbegong-isolated/router" relay fingerprint
```

Bubblewrap hides the home directory, other profiles and host processes.
The daemon sees its executable and system libraries read-only, private
temporary files and its own writable router directory. **Networking is
shared with the host**, including loopback. Protect local services. Keep
the control port private. Do not expose this deployment to the Internet.
Use a disk quota for the entire profile.

Stop the unit before backup or upgrade. Back up the whole
`~/.local/state/wobbegong-isolated/` directory, including `settings.json`
and `router/`, using the precautions below. After the package update,
use `start` with the same account and home directory. Define the shell
function again in a new terminal. This unit does not start at boot.

```sh
systemctl --user stop wobbegong-isolated.service
# After the backup and package update
run_isolated_router start
```

Compare the fingerprint again before allowing peers to reconnect.
`start` refuses a missing key and `init` refuses an existing profile. If
startup fails, check the disk mount, ownership, private file permissions
and backup. Never initialize a replacement over lost or unmounted state.
On Manjaro x86-64, upgrading signed packages from v0.1.3 to the staged
v0.1.4 candidate preserved the fingerprint, media limit, expiry and an
encrypted attachment retrieved by a fresh client with the uploader offline.

### Change the isolated router's limits

Use the matching `wbg` and `wbgd` from one package. With v0.1.3 and the
staged v0.1.4, the launcher uses the quota and retention from `init`.
After upgrading to a development build with `wbg router limits`, **start
the isolated router once before editing limits**. The updated launcher
keeps the original quota and retention in `router/router-limits.json`.
If you already saved a policy, that file takes precedence. The outer
`settings.json` then stores only the address and port.

For example, to set a 32 MiB media limit and 12-hour retention while
keeping the other limits, use the same login and the shell function above.
Omitting `--data-dir` would target the regular packaged router.

```sh
state="$HOME/.local/state/wobbegong-isolated/router"
wbg --data-dir "$state" router limits &&
  systemctl --user stop wobbegong-isolated.service &&
  wbg --data-dir "$state" router limits --media-mib 32 --retention-hours 12 &&
  run_isolated_router start
```

After startup, check `media_storage.quota_bytes` and
`media_storage.relay_retention_hours` with `wbg --data-dir "$state" status`.
[Router limits](ROUTER_LINKS.md#change-router-limits) apply to new copies.
Existing copies keep their deadlines. If a migrated policy is missing,
invalid or unsupported by the installed package, the launcher stops.
Restore the matching package and the complete stopped profile.

## Back up and upgrade

1. Confirm you have the vault passphrase before stopping your last open
   client. Privately record the account ID and `media_storage.quota_bytes`
   from `wbg status`. Locate the vault with `wbg vault list --selected`.
   For an explicitly selected service vault, add `--service-vault` after
   `wbg` in both commands. For the router, record `wbg router fingerprint`
   and the quota from `wbg --data-dir "${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router" status`.
2. Run `systemctl --user stop "$unit"` for the selected service. Check
   that `systemctl --user is-active "$unit"` prints `inactive`.
   Make an encrypted cold backup of the entire vault or router state
   directory, including `daemon.lock`, `hop.key`, `profile-role`, `blocks/`, `mailboxes/`
   and any `router-identity.pub`, `router-blockstore.id` and
   `router-mailbox.id` files. Include separately mounted directories
   and their contents. Back up the user's
   `${XDG_CONFIG_HOME:-$HOME/.config}/wobbegong/` settings and systemd
   overrides. Preserve ownership and permissions. Exclude IPC credentials such as
   `daemon-ipc.json`. Keep one writer per profile. Never start a live clone.
3. Run the [update command for the guest OS](../README.md#updates).
   Arch and Manjaro upgrade the whole system. Confirm the original data
   disks are mounted and the profile and `hop.key` are present before
   starting. Keep your recorded fingerprint separate from both directories.
   In development builds, [inspect the stopped mailbox](#check-hosted-data-after-restoring-a-router)
   before starting a restored router.
4. Run `systemctl --user daemon-reload && systemctl --user start "$unit"`.
   Check `wbg updates`, unlock the headless vault and compare the recorded
   identity, quota and service limits. Reopen a saved message and an
   offline attachment, or check `wbg router links` on the router. Stop
   on any identity mismatch and check the selected directory and disk.

### Check hosted data after restoring a router

For a private trial, use a non-sensitive file and two test accounts. Keep
the sender's original. Before stopping the router, record its identity
with `wbg router fingerprint`. Note the media quota, reserve, active copies
and next expiry from `wbg router status`.
Have the recipient disconnect and wait for **Stored remotely** on a new
test DM. Stop the sender too. Back up the stopped router as described above.

**Before the first restart**, development builds after staged v0.1.4 can
check the restored mailbox. Run this as the router owner, while the router
is stopped. Leave the original backup untouched.

```sh
wbg router verify-mailbox
```

Compare the fingerprint with your separate record. When both directories
are available, keep the original and restored copy stopped. Use the next
command to compare every queue with the original, including its exact
modification time. That timestamp controls expiry. A backup tool that
rounds or resets timestamps can change how long queues survive.

Enter just the saved `SHA256:…` fingerprint, without the router address.
If the original is unavailable, leave its prompt blank for a structural
check of the restored directory alone.

```sh
(
  printf 'Restored router directory: '
  IFS= read -r restored_router &&
  printf 'Stopped original directory (Enter if unavailable): ' &&
  IFS= read -r original_router &&
  printf 'Fingerprint recorded before backup: ' &&
  IFS= read -r saved_fingerprint || exit 1
  set -- --expect-fingerprint "${saved_fingerprint:?Enter the recorded fingerprint}"
  if [ -n "$original_router" ]; then
    set -- "$@" --against "$original_router"
  fi
  wbg --data-dir "${restored_router:?Enter the restored directory}" router verify-mailbox "$@"
)
```

The check uses the existing profile lock, public identity and matching
mailbox and storage markers. Keep `daemon.lock` in the backup. The check
opens no database or network connection. It reports only the public fingerprint
and aggregate counts. A queue can hold messages, receipts and retries.

- **Exit 0** means the available queues passed the structural checks.
  With `--against`, the identity, volume marker, queue names, bytes and
  modification times also matched. Without the original, a wholly missing
  queue can pass. Neither check proves freshness, validates hosted media
  or confirms delivery.
- **Exit 1** warns about a difference between copies, empty or incomplete
  files, expiry or excess data. Startup may discard entries. Keep both
  copies stopped and check the backup first.
- **Exit 2** means the check could not confirm the profile or inspect it
  safely. Check the fingerprint, owner, private permissions, volume markers
  and directory contents. A comparison needs two distinct directories.
  Linked or unexpected files, more than 2,048
  queues or over 128 MiB of queue files stop the scan. Avoid deleting
  files or creating missing markers to silence an error.

After restoring the router, compare the saved fingerprint, limits, copy
count and expiry before allowing either client back online. On development
builds, run `wbg router doctor` before restarting again. If it reports
**Mailbox recovery was incomplete at startup**, keep the original backup
untouched. A queue contained data the router could not load. It keeps
usable entries up to the first unreadable frame, subject to the usual
expiry and capacity limits. A later restart can show a clean queue after
compaction. It cannot establish whether all the original entries survived.

Start only the recipient. Check that the queued message appears once. On the earlier
attachment, [verify the full copy](MEDIA.md#verify-a-full-relay-copy) from
the restored router. This development check reads every part from that
router even when another copy exists. Bring the sender back online and
check for **Delivered** or **Read**. A successful read checks one file
at that moment. It cannot prove that every hosted file survived.

### When a router cannot verify its identity

Development builds after v0.1.4 refuse to replace a missing `hop.key`
when the router role, identity record or old stores are still present.
On first startup or upgrade the daemon records the current public key in
`router-identity.pub` beside the private key. The managed service at the
default location keeps a second copy in
`${XDG_CONFIG_HOME:-$HOME/.config}/wobbegong/`. With that copy intact,
the service can detect an empty state disk or another router's profile.
Custom state directories rely on their own files.

If verification fails, stop the service. Check the mount, selected
directory, ownership and permissions. Restore the matching state and
settings from the same backup. Never delete the records to force startup.
If all records are gone, an empty directory can still look like a new
install. An older backup without a public record can only establish a
baseline from its existing key. Compare the fingerprint with your separate
record before reconnecting peers. A match checks identity alone. Check the
stored data and permissions separately.

### When a router cannot open its media store

If startup reports **Cannot open the expected router media store**, keep
the service stopped. Check that the disk containing `blocks/blocks.db`
is mounted in the right place, writable by the service account and has
free space. If restoring from backup, restore the whole stopped profile
and its configuration together. Keep the original files while checking
the restore. Never create an empty database or delete a marker to force
startup. After restarting, [check hosted data](#check-hosted-data-after-restoring-a-router)
and verify that pause, drain and account settings are still correct.

In development builds after v0.1.4 the first successful startup records
the database ID in `router-blockstore.id` beside `hop.key`. The managed
service at the default location keeps another copy in the same configuration
directory as `router-identity.pub`. The database records its ID and the
router’s public key. A missing or different database stops startup before
the router accepts connections. Offline compaction also checks the saved
ID. A working router with an older, unmarked database can enroll on upgrade.
Confirm the original disk is present before that first upgrade.

These checks can identify a swapped disk. They cannot establish who owned
an unmarked legacy database, detect an older copy of the same store or
verify that all hosted data survived. A layout where both the profile
and all configuration records are gone can still look like a new install.

### If the media disk changes while running

On a development Linux router, **Media disk unavailable or changed** in
`wbg router doctor` means the router lost access to its original
`blocks/` directory or `blocks.db` file. It stops reading, storing and
confirming media copies. Database-backed controls such as drain can
also be unavailable. Message forwarding and mailbox delivery run
separately. The warning stays on until restart.

1. Check `wbg router doctor` for a separate mailbox warning. If queued
   mail is in memory only, let recipients reconnect before stopping.
2. Stop the router. Restore the original mount, directory and database.
   Keep the database and its journal on the same disk.
3. Restart the router. Run `wbg router doctor` and
   `wbg router settings` again, then [check hosted data](#check-hosted-data-after-restoring-a-router).

The router checks the directory and file before database operations.
It measures available space on the original directory's filesystem.
Always stop the service before moving storage. These checks cannot
protect a write already in progress or detect damage inside the file.

### When a router cannot verify its mailbox

If startup reports **Cannot verify this router's mailbox**, keep the
service stopped. Make sure the original disk is mounted at `mailboxes/`
and the service user can read it. Use a real directory or mount point.
Symbolic links are refused. If necessary, restore the complete stopped
profile and matching configuration together. Do not create an empty
directory or move marker files between disks to get past the check.
After restoring, [check a queued DM](#check-hosted-data-after-restoring-a-router).

Development builds after v0.1.4 record the router's media store ID in
`mailboxes/router-mailbox.id` and beside `hop.key` in `router-mailbox.id`.
The default managed service keeps another copy in its configuration
directory. A missing or mismatched mailbox marker stops an enrolled
router before it accepts traffic.

Confirm the correct mailbox disk is present **before the first upgrade**.
An older unmarked directory can be enrolled in place. The first check
cannot establish that it belongs to this router. A matching ID cannot
detect an old copy of the same volume or a missing individual message.
Stop the service before changing mounts.

### If the mailbox disk changes while running

Development Linux routers hold the original directory open and use
`/proc/self/fd` for mailbox files. Keep procfs available inside the
router container. If the original path disappears, becomes inaccessible
or points elsewhere, the router stops writing queues and confirming new
storage. It can still forward messages and hold bounded queues in memory.
Run `wbg router doctor` to check for **Mailbox disk unavailable or changed**.

1. [Drain the router](ROUTER_LINKS.md#drain-a-router-before-stopping-it)
   to stop new deposits. Let recipients reconnect and collect pending
   mail while the router is running. Ask senders to check for receipts.
2. Stop the router before restoring the mount. Anything left only in
   memory will be lost on shutdown. The original disk may still have
   messages collected while disk writes were paused.
3. Restore the original mailbox disk, restart and run `wbg router doctor`
   again. Check delivery and the saved drain setting before reopening
   the router to new traffic. Restoring the path alone leaves writes paused.

The running check compares the directory's device and inode at the time
of access. It cannot detect every disk error or changes inside the same
directory.
