# Private router lists for development

Most people can leave the host blank and review a nearby router once.
An administrator can preconfigure trusted routers for a group that wants
automatic connections from first unlock. The Linux v0.1.3 client supports
a local list. There is no public directory, default signing key or online
update service.

## Prepare a private list offline

On an offline Linux computer with Python 3.10+ and the `cryptography`
package, open a private terminal in the development checkout.
Use a separate signer for each group. Keep all working files outside the
checkout in a directory you own, with no symlinks in its path.

Run once per signer. Enter a strong passphrase at the prompt. The script
creates a new encrypted Ed25519 private key in PKCS#8 format. Keep it
offline, mode 0600, separate from account and router keys.

```sh
(
  set -eu
  umask 077
  work="$HOME/.local/share/wobbegong-signing/group-a"
  install -d -m 700 "$work"
  python3 scripts/sign_router_directory.py init "$work/signer.pem"
)
```

Save `routers.json` alongside the key as a UTF-8 array of 1–8 entries
(maximum 4096 bytes, mode 0600). Replace this placeholder with the
operator's verified pin. Use an RFC 1918 IPv4 address and a nonzero TCP
port. Check each operator's identity, independence and reachability
separately. See the [document limits](#signed-document).

```json
[{"operator":"site-a","pin":"192.168.1.50:19410#ROUTER_PUBLIC_KEY"}]
```

Choose a **new** output directory for each issue. The default lifetime
is one hour. Append `--hours N` to choose 1–24 whole hours.

```sh
work="$HOME/.local/share/wobbegong-signing/group-a"
python3 scripts/sign_router_directory.py sign "$work/signer.pem" "$work/routers.json" "$work/issue-001"
```

The new folder contains only `router-directory.pub` and
`router-directory.json`. Share these only with the intended group.
Anyone with the list can read its private addresses and operator names.

## Verify and renew the list

On Linux, use the development CLI as the owner of the receiving profile.
Before first use, compare the **entire signer public key** through an
independent trusted channel. Save that verified key as `router-directory.pub`
(mode 0600) in the existing private profile directory (mode 0700).

For first installation and renewal, set `profile` to that directory and
`incoming` to a local copy of the new issue folder. The receiving user
must own the incoming list. Use mode 0600 and keep the system clock accurate.

```sh
wbg directory install "$profile" "$incoming"
```

The command reads only `router-directory.json` from the issue folder.
It verifies the list against the profile's pinned key, then replaces
the list atomically. It never imports the key beside the incoming list.
To inspect the installed pair, run `wbg directory check "$profile"`.
This read-only check reports the router count or withdrawal and expiry,
exits nonzero on failure and never probes routers.

Renew before expiry. Reinstalling an identical current issue is safe.
Even after expiry, the installer rejects an earlier `issued_at` or
different content with the same timestamp.

### Check whether listed routers answer

Development builds after v0.1.4 can check the primary list installed
with `wbg directory install`. Run this on a trusted network where you
have permission to contact the listed routers. Each one you contact
can see your source IP. Use the profile of a running private-list router
or an unlocked client in **Automatic** mode with no saved or configured
routers. The check respects local access rules.

```sh
wbg directory probe "$profile" --consent
```

This checks each eligible entry once, including backups that have never
been selected. It checks up to two entries at a time with a four-second
limit per entry. It skips this router and excluded keys. It never reads
the transit list, saves a pin, changes the primary or binds a tunnel.
The result lists positions in the signed document without printing
addresses, operators or keys. The command exits unsuccessfully if an
attempt fails or no router was verified.

**Verified** means this machine reached the expected key at that
moment. To confirm two-way forwarding, check [both routers](ROUTER_LINKS.md#if-messages-only-travel-one-way)
and exchange a DM with receipts. A timeout can indicate a firewall or
an unavailable network. For a refused connection, check the router
service and port. For a key mismatch, stop and confirm the current key
with the operator independently. A new or withdrawn issue during the
check invalidates the report. Check the current list before trying again.

### Protect against restoring a withdrawn list

After v0.1.4, the development installer records the accepted publisher,
issue time and content digest in `router-directory.accepted`. The main
list and `transit/` each have their own record. For an existing working
list, run `wbg directory install "$profile" "$profile"` once after
independently confirming that issue is still current. The command
creates the record even when the signed list already matches. The
read-only `check` command never creates a record.

Once recorded, use **install** or **rotate** for every change. Copying
another signed JSON file directly suspends recommendations from that
list. If an update stops or just the JSON was lost, reinstall the same
current issue or a newer one. If the record is damaged, restore it from
a trusted current backup. Do not remove it to bypass an error.

Back up the record, list and publisher key together. Earlier clients
ignore the record. A full rollback of all three files or removal of the
record defeats this local check. Confirm the current issue and publisher
independently before using a restored profile.

## Withdraw all recommendations

Update affected Linux clients, routers and installers to a development
build after v0.1.4 first. Older versions reject withdrawal notices. On
the offline signer, use the list's existing key and a new output folder.
The notice must have a strictly later `issued_at` than the outgoing list.

```sh
work="$HOME/.local/share/wobbegong-signing/group-a"
python3 scripts/sign_router_directory.py withdraw "$work/signer.pem" "$work/withdrawal-001"
```

The default lifetime is one hour. Append `--hours N` for 1–24 whole hours.
Distribution is manual. Before expiry, deliver the signed notice to each
affected profile and set `incoming` to the received folder. For a separate
[transit list](#use-a-backup-path-for-dms), use its own signer and set
`profile` to that profile's `transit/` directory for both commands.

```sh
wbg directory install "$profile" "$incoming" &&
  wbg directory check "$profile"
```

Only that list's temporary recommendations are withdrawn. Manual pins,
router approvals, LAN discovery and mesh policy stay unchanged. Keep the
notice installed after expiry so the installer still rejects older issues.
To resume recommendations, sign and install a normal list with a strictly
later `issued_at` than the notice.

## Rotate a private directory signer

Linux development builds after v0.1.4 support offline rotation. Ordinary
`directory install` keeps the trusted key unchanged. Rotation affects one
private list. It neither changes mesh membership nor revokes separate
router approvals. There is no public directory to update.

1. Stop the client or router using the initialized profile. Back up
   `router-directory.pub`, `router-directory.json` and the existing
   `router-directory.accepted` together in a private folder outside the
   profile.
2. Verify the full **43-character public keys** of the current and replacement
   signers through trusted channels independent of the incoming files. Get a
   current list signed by the replacement with a strictly later `issued_at`.
   Rotation authenticates the installed list even if it has expired.
3. Set `profile` and `incoming` as above. Run as the profile owner. Enter the
   verified current public key, then the replacement public key. Type
   `ROTATE` to confirm. Only the JSON is read from the incoming folder.

   ```sh
   wbg directory rotate "$profile" "$incoming" &&
     wbg directory check "$profile"
   ```

For a [backup DM path](#use-a-backup-path-for-dms), back up the pair in
`transit/` instead. Pass the **parent profile** to
`wbg directory rotate "$profile" "$incoming" --transit`. This changes only
`$profile/transit`. Check it with `wbg directory check "$profile/transit"`.

**If interrupted**, keep the profile stopped. The installer records the
decision first, then replaces the list and finally the key. A mismatch
disables recommendations. If the old signer is still trusted, restore
only the old key and signed list from the verified private backup.
Keep the latest acceptance record in place and repeat the same rotation
using the verified replacement issue. If the previous signer or backup
cannot be trusted, keep the suspect files aside and obtain a verified
current set from your administrator. Check the issue date independently.
Restart only after the intended key and list pass verification.

## Configure a client

1. Verify each operator and the router's full address and public key through
   a channel you trust. Confirm that the private TCP endpoint is reachable.
2. Provision the directory signer's Ed25519 public key separately in
   `router-directory.pub` in the chosen client data directory. Use unpadded
   base64url and an optional line ending. Keep the private signing key off
   the client. A list cannot authorize its own signer.
3. On Linux, [verify and install the list](#verify-and-renew-the-list)
   with the development CLI. On earlier builds, put the signed document
   in `router-directory.json` in the same directory as the key.
   Both files must be regular files owned by the account running the client.
   On Linux use mode 0600. Use the installer for subsequent updates.
4. Start the client and unlock the vault. For a new account, keep the
   suggested name, leave the host blank, set a passphrase and press Enter.
   **Mesh** shows the connection state. Automatic mode can try two authorized
   routers at once and rotates through other candidates on failure. A key
   mismatch stops admission. A directory connection never becomes a saved
   key without an explicit selection. If the list expires, Mesh explains
   why automatic connections stopped. LAN search stays available when
   permitted. The client retries when a valid list replaces the expired one.

A saved or explicitly configured router takes precedence, even during an
outage. **Only routers I choose** and **Offline** disable the list. The
client rechecks recommendations every few seconds and before admission.
Replacing the list withdraws removed temporary connections. Revoking a
directory entry does not override a separate manual approval.

### Choose a temporary or saved router

In development builds, open **Mesh** and look for a temporary recommendation.
Choose **Make primary for now** on a connected standby to try it without
saving a key. The list can still withdraw it. The CLI equivalent is
`wbg peers prefer HOST:PORT#KEY` using the exact `prefer_spec` from
`wbg status`.

Choose **Save permanently** only if you want to manage that trust yourself.
Copy the full key, verify it with the operator through a separate channel,
then check the box and save. Saving stops automatic list selection. Other
temporary routers can disconnect, so messages that require them may queue.
The key stays trusted after the list expires or the operator is removed.

From the CLI, use the exact `save_spec` of a live `temporary_recommendation`
from `wbg status` in `wbg peers save HOST:PORT#KEY --confirm-recommendation`.
If the recommendation changes, check the list and key again. Ordinary
connected routers use `wbg peers save HOST:PORT#KEY` without the flag.
`wbg peers forget HOST:PORT#KEY` removes saved trust and can leave the
connection open. To disconnect and refuse the key across restarts, use
`wbg peers block HOST:PORT#KEY`.

## Understand a private connection problem

In development builds, open **Mesh and routers** on a client or run
`wbg router links` on the router. The private list summary shows the time
left on a verified list and counts live outgoing tunnels to eligible peers.
It skips this device’s own entry. Check the failure reason before changing
settings.

| What you see | What to do |
| --- | --- |
| Expired or not valid yet | Check the clock on both devices. Ask the publisher for a current signed list. |
| Cannot verify the list | Check the file permissions and verify the publisher key independently. |
| Excluded by local rules | Ask the administrator which routers this device can use. Keep the restrictions in place. |
| Timed out or unreachable | Check the network or VPN, the router’s availability and the firewall for its listed TCP port. |
| Connection refused | Confirm Wobbegong is running as a router on that host and port. |
| Identity verification failed | Confirm the port and router fingerprint with the operator through a separate trusted channel. |

The summary uses existing connection attempts. It can show one working
router and a failed attempt to another. On current development builds,
**entry #2** means the second router in the installed signed list. Count
from one, including your own router and any entries local rules exclude.
Ask the publisher to check that position in the same issue of the list.
Positions can change after renewal. Older builds may show only the reason.

The summary omits individual addresses and keys. A connected tunnel alone
cannot confirm that another router allows return traffic or that a DM arrived.

## Run a router with a private list

This option requires a development build newer than Linux v0.1.3.
Use one process, a separate data directory and a different listen address
or port for each group. Never copy one group's router state into another.
Each directory has its own identity, mailbox, approvals and trust anchor.

Run these commands from the development checkout. Enter the private IPv4
address assigned to this computer on the intended LAN or VPN. Leave the
terminal open while the router runs.

```sh
(
  set -eu
  cargo build --locked -p wbg-daemon --bin wbg --bin wbgd
  printf 'This computer’s private IPv4 address (for example 192.168.1.50) '
  read -r address
  profile="$HOME/.local/state/wobbegong-private-a"
  install -d -m 700 "$profile"
  target/debug/wbgd --managed-router --relay --allow-pinned-remote-relays \
    --data-dir "$profile" --listen-addr "$address:19410" --bootstrap-relay directory
)
```

The router starts independently. From a second terminal, check its identity
and connections.

```sh
profile="$HOME/.local/state/wobbegong-private-a"
target/debug/wbg --data-dir "$profile" router fingerprint
target/debug/wbg --data-dir "$profile" router links
```

Install the two files described above in this profile. Use a list signed
for this group. The router checks the files every few seconds, verifies
each destination before admitting it and tries up to two upstreams. It
withdraws connections when the list expires, becomes invalid or loses
an entry. It ignores LAN suggestions, saved client destinations and
addresses learned from peers. Add `--notify-first-router` for one
address-free notice when the first connection succeeds.

For a helper behind NAT, include the upstream on the helper's list and
the helper on the upstream's list. Give the upstream operator the helper's
fingerprint through a trusted channel. On the upstream, compare it and
run `target/debug/wbg --data-dir "$profile" router approve`. Check for
**return forwarding available** on the helper. No port forwarding is
needed on the helper. Incoming and outgoing links are reported separately.
An observed link proves nothing about public internet reachability.

For a second group, use a new profile such as `wobbegong-private-b`, a
distinct listener such as port 19411 and that group's own signer and list.
Use directory mode throughout both groups. A router running in ordinary
mode could share an announced address with other peers. These controls
govern router introductions and return paths. Keep listeners on trusted
networks. Full user and device membership enforcement remains open.

## Restrict a profile to specific routers and devices

This is a development feature after v0.1.4. Use a separate data directory
for each group. Upgrade every participating client and router before
enabling it. Keep the listeners on a trusted LAN or VPN.

1. Start each new profile once on loopback to create its identity.
   To keep it closed from the first start, first put
   `{"version":1,"allow":[]}` in `mesh-access.json` inside its data
   directory. Set the file mode to 0600 on Linux.
2. Run `wbg --data-dir "$profile" mesh key` for each profile or
   `wbg router key` for the installed router. Give the administrator
   the **public** output through a trusted channel. Keep `hop.key` private.
3. In each profile, list the public keys of the approved routers and end
   devices on its routes. Replace the example labels below. An optional
   block overrides an allow, even after a peer changes its address.

```json
{
  "version": 1,
  "allow": ["ROUTER_KEY", "ALICE_DEVICE_KEY", "BOB_DEVICE_KEY"],
  "block": ["BOB_DEVICE_KEY"]
}
```

4. Start or restart each profile with its file in place. Choose the
   approved router using a pinned invitation or signed private list.
   Existing router approvals still apply. LAN discovery and sharing
   peer lists are off. A host without a verified key cannot join.

Use the same file format on routers and clients. Each key is 43 unpadded
base64url characters. The file limit is 16 KiB and 256 entries total.
Replace the file atomically. Running restricted profiles check it every
two seconds. A missing or invalid file closes access. Restore a valid
file to resume. The `mesh-access.required` marker prevents accidental
reopening after restart. To deliberately return to ordinary networking,
stop the profile and move **both** files out of the data directory.

This controls device connections. Each participant needs its own rules
and receives updates separately. A local block does not recall copies
already sent. Account enrollment and organization-wide revocation remain
separate work. Keep personal accounts in a different profile.

## Run a managed group pilot

Use version 2 of `mesh-access.json` for a private group on development
builds after v0.1.4. The pilot covers contact invitations and encrypted
direct messages. Use one account per device, a new data directory per
group and separate personal profiles. Never share a profile, a router
identity, a vault or a signing key between groups.

### Set up a group without editing JSON

Use a Linux development build on each computer. Start with separate
profiles on a trusted LAN or VPN. Keep discovery off, leave the upstream
blank and use loopback for initial setup. The group rules only apply
after installation and restart. For a profile that must deny connections
from its very first launch, use the manual closed setup above instead.

1. On each chat computer, create and unlock a separate account for this
   group. This example uses an existing profile named `work`. Run the
   following in a private terminal. Give the single output line to the
   administrator. It contains the account ID and public device key.

   ```sh
   wbg --profile work mesh enrollment
   ```

2. On each dedicated router, start it once and give the administrator
   the public key from this command.

   ```sh
   wbg router key
   ```

3. As administrator, verify each value independently with its owner,
   then prepare the files in a **new** folder. No profile is changed.

   ```sh
   wbg mesh prepare "$HOME/office-a"
   ```

   Enter a group name such as `office-a`. Paste one router key per line
   and press Enter on an empty line. Paste one enrollment line per
   person, then finish with another empty line. Check every entry before
   typing `SAVE`. Press Enter at review to discard the draft.

4. Send **only** `router.json` to each router operator. Give `client.json`
   only to the group's chat users. It contains everyone's account IDs
   and public device keys. Transfer privately, keep the files in the
   receiving user's home folder and compare the entries independently.
   The files are unsigned. Never share keys from private files.

5. Stop the group profile on each computer. Closing one browser tab may
   leave the app running. On a chat computer, run the following, check
   that the starred entry matches your enrollment and type `install`.

   ```sh
   chmod 600 "$HOME/client.json" && wbg --profile work mesh install "$HOME/client.json"
   ```

   On a dedicated installed router, use the router service account.
   Review its starred key before typing `install`. If installation fails
   or you cancel, the service stays stopped.

   ```sh
   chmod 600 "$HOME/router.json" && systemctl --user stop wobbegong-router.service && wbg router mesh install "$HOME/router.json" && systemctl --user start wobbegong-router.service
   ```

6. Reopen the group accounts and connect to an approved router using its
   verified invitation. Exchange contact invitations and check safety
   codes. A single-router group needs single-router routing enabled.

This installs the first managed group only. A profile with an existing
policy or required marker keeps it. A client checks its public device key
at installation. Check the account ID yourself before confirming. No
account credentials are required to prepare or install the files.

### Enroll two people and a router

1. Start fresh profiles on loopback with discovery off. Create and unlock
   each account locally. Leave any upstream blank. An empty managed
   membership list also permits local enrollment without network access.
2. Each member privately gives the administrator two **public** values
   from their own profile. Run these commands in the development checkout
   with `profile` set to the active data directory. The second command
   extracts only the account ID from the unlocked client's local status.

   ```sh
   target/debug/wbg --data-dir "${profile:?Set profile to your group data directory}" mesh key
   target/debug/wbg --data-dir "${profile:?Set profile to your group data directory}" status | python3 -c 'import json,sys; print(json.load(sys.stdin)["account"]["account_id"])'
   ```

3. The router operator supplies its public device key using the first
   command. Verify the values with each person over an independent
   channel. Keep passphrases, private key files and IPC credentials local.
4. Stop the profiles and install the appropriate file on each computer
   with mode 0600. Replace the labels in the following templates. Use the
   same group name on every profile. The name is a local label, while
   the approved keys and verified accounts establish membership.

**Each client** gets account-to-device bindings, including its own.

```json
{
  "version": 2,
  "mesh": "office-a",
  "routers": ["ROUTER_KEY"],
  "members": [
    {"account": "ALICE_ACCOUNT_ID", "device": "ALICE_DEVICE_KEY"},
    {"account": "BOB_ACCOUNT_ID", "device": "BOB_DEVICE_KEY"}
  ],
  "block": []
}
```

**Each router** gets the router and device keys, including its own router
key. Leave account identifiers off the router.

```json
{
  "version": 2,
  "mesh": "office-a",
  "routers": ["ROUTER_KEY"],
  "devices": ["ALICE_DEVICE_KEY", "BOB_DEVICE_KEY"],
  "block": []
}
```

Restart the router on the group's trusted LAN or VPN. Share the pinned
router invitation with both clients. Restart the clients, unlock and
connect. Exchange a Wobbegong contact invitation and verify safety codes.
In a one-router pilot, leave strict two-router routing off. Losing the
only router queues a DM locally. A group invitation cannot add an unknown
device or authorize a different network.

### Revoke access

On Linux development builds, use the command for the current profile.
Do this on **every remaining router first**, then each remaining client.
Keep the group file private. Paste just the departing device's public
key, review the entry and type `block`. Press Enter to cancel.

| Where | Command |
| --- | --- |
| Dedicated router | `wbg router mesh block` |
| Client with profile `work` | `wbg --profile work mesh block` |

The command also accepts an enrolled router key. Removing the last router
can leave messages queued. A running profile reloads the file in about
two seconds. Check the other computers separately. No central service
distributes the change. A blocked device still has its previous history.
If the group has reached the file limit, ask the administrator to
reissue the roster with enough room for revocations.

For a manual update, use the same key on all computers.
Add the departing device's public key to `block` on **every** router
and client. Update routers first. Use atomic file replacement and allow
two seconds for each running profile to reload. Check the router's
connections. A blocked member retains local history. The other person's
unconfirmed messages stay queued. Previously received copies remain with
their recipients.

The group name uses 1–32 lowercase letters, digits or interior hyphens.
Keep the files within the size and entry limits above. A device key cannot
hold both roles. Provision a fresh identity for a replacement user.
The process remembers prior assignments until shutdown. Across a restart
the local marker pins the group and role, and the administrator's current
file determines membership. Keep replacements current on every machine.
The pilot has no central revocation service or protection against an
administrator restoring an old policy. A group name alone provides no
isolation if an operator reuses device keys.

## Use a backup path for DMs

This option requires the development build after Linux v0.1.4 on the
clients and routers. Suppose Alice connects to A and Bob connects to C.
They normally use A and C directly. If those routers cannot reach each
other, a third router B can carry encrypted traffic between them.

1. Connect A to B and B to C. Verify the router fingerprints and approve
   the return direction on each link. Connect a second middle router D
   to the same two routers if you want automatic failover.
2. In **each client's** data directory, create a private `transit/` folder.
   Follow the [client instructions](#configure-a-client) for its
   `router-directory.pub` and `router-directory.json`. List B first and D
   second. Use a separate signer if different people manage these lists.
   Keep the client's normal first router unchanged.
3. Choose automatic mode. Strict routing can stay on. The clients check
   existing links through their own approved first router and try the
   middle routers in list order. They never connect to B or D directly
   based on this list. Both directions need a working path for receipts.

The client checks up to two connected first routers and eight middle
routers, with at most two checks in flight per selection. A missing,
invalid or expired transit list disables this fallback. **Offline** and
**Only routers I choose** also disable it. Without a permitted path the
sender keeps the encrypted DM in its local queue until a route returns.

## Signed document

The following example shows the format. Placeholder values are not valid
keys or signatures.

```json
{
  "directory": {
    "issued_at": 1800000000,
    "expires_at": 1800003600,
    "routers": [
      {"operator": "site-a", "pin": "192.168.1.50:19410#ROUTER_PUBLIC_KEY"}
    ]
  },
  "signature": "DIRECTORY_SIGNATURE"
}
```

Sign the ASCII bytes `wbg.v1.router-directory`, one zero byte, then the
compact UTF-8 JSON of the inner `directory` object in the field order
shown above, without whitespace or a trailing newline. Use Ed25519 and
unpadded base64url for the signature and router keys.

- Use Unix seconds. The list must be current and valid for at most 24 hours.
- Limit the file to 4096 bytes. Normal lists require 1–8 entries. Each needs
  a unique operator ID, private IPv4 endpoint with port and public key.
  Operator IDs contain 1–32 lowercase ASCII letters, digits or hyphens.
- For withdrawals, sign the inner fields in the exact order shown in
  `{"issued_at":1800000001,"expires_at":1800003601,"routers":[],"withdraw_all":true}`.
  An empty list without the explicit withdrawal flag is rejected.
- Check operator independence yourself. Distinct names or keys cannot
  establish ownership. Deliver replacements before expiry and remove
  revoked entries promptly. There is no instant remote revocation or
  protection against replay of a still-valid older list by a local writer.

Client lists govern initial router selection. A signed list alone cannot
isolate an organization or authorize public internet routing.
