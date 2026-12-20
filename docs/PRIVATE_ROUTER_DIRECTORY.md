# Private router lists for development

Most people can leave the host blank and review a nearby router once.
An administrator can preconfigure trusted routers for a group that wants
automatic connections from first unlock. The development client supports
a local list. There is no public directory, default signing key or online
update service.

## Configure a client

1. Verify each operator and the router's full address and public key through
   a channel you trust. Confirm that the private TCP endpoint is reachable.
2. Provision the directory signer's Ed25519 public key separately in
   `router-directory.pub` in the chosen client data directory. Use unpadded
   base64url and an optional line ending. Keep the private signing key off
   the client. A list cannot authorize its own signer.
3. Put the signed document in `router-directory.json` in the same directory.
   Both files must be regular files owned by the account running the client.
   On Linux use mode 0600. Replace files atomically when updating them.
4. Start the development client, leave the host blank and unlock the vault.
   **Mesh** shows the connection state. Automatic mode can try two authorized
   routers at once and rotates through other candidates on failure. A key
   mismatch stops admission. A directory connection never becomes a saved
   key without an explicit selection.

A saved or explicitly configured router takes precedence, even during an
outage. **Only routers I choose** and **Offline** disable the list. The
client rechecks recommendations every few seconds and before admission.
Replacing the list withdraws removed temporary connections. Revoking a
directory entry does not override a separate manual approval.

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
- Limit the file to 4096 bytes and one to eight entries. Each entry needs
  a unique operator ID, private IPv4 endpoint with port and public key.
  Operator IDs contain 1–32 lowercase ASCII letters, digits or hyphens.
- Check operator independence yourself. Distinct names or keys cannot
  establish ownership. Deliver replacements before expiry and remove
  revoked entries promptly. There is no instant remote revocation or
  protection against replay of a still-valid older list by a local writer.

Client lists govern initial router selection. A signed list alone cannot
isolate an organization or authorize public internet routing.
