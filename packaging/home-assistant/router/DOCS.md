# Wobbegong Router

This experimental local app runs an account-free router on an **amd64**
Home Assistant host with Supervisor. It needs no chat vault, browser pairing
or account passphrase. It has no web interface.

## Start privately

1. Copy the complete staged folder to `local_apps/wobbegong_router` on
   the host. Put `config.yaml` directly inside that folder. Follow the
   [Home Assistant local app instructions](https://contributors.home-assistant.io/apps/first-app/)
   to open **Settings → Apps → Install app** and choose **Check for updates**
   in the menu. Install **Wobbegong Router** from **Local apps**.
2. Leave the defaults in place and select **Start**. The first start creates
   the router identity in persistent `/data`. It listens only inside its own
   container on loopback. No host port is published.
3. Open **Log** and record the public fingerprint. Use it to verify this
   router before trusting a connection. Startup is manual by default.

### Interrupted setup

If the first start failed, leave **Private network** and **Background mail**
off. Check free space and the app settings, then select **Start** again.
The app can retry a marked first setup that contains only empty folders
and initial limits. A complete profile reopens with its existing identity.

If setup still stops, keep the app stopped and back up its data before
seeking help. Do not delete the profile or any keys. If this router
previously ran, follow [the restore steps](#back-up-update-and-restore).

## Connect trusted devices

Only continue on a trusted LAN or VPN. Restrict inbound TCP 19410 to that
network at the firewall. Keep the port closed to the internet.

1. Enable **Private network** in **Configuration**. Other apps on the
   container network may now reach this router, even without a host port.
   Router discovery is off.
2. To accept connections from other devices, map **19410/tcp** to host
   port **19410**. Leave it disabled for an outgoing upstream link alone.
3. Save and restart. On each client enter the Home Assistant host's private
   address, for example `192.168.194.10:19410`. Check the fingerprint against
   the app log before accepting.

### Link another Wobbegong router

Leave **Upstream router** blank for the first router. To join another
router on your network, ask the operator of the trusted Linux Wobbegong router
to run `wbg router invite`. Confirm the invitation with them over a
trusted channel. Enter it in **Upstream router**, save and restart.
It must look like `192.168.194.20:19410#PUBLIC_KEY` with the other router's
reachable private IPv4 address, TCP port and complete public key. The
operator can get the key alone with `wbg router key`. A fingerprint cannot
replace this key.

For return forwarding, share the public fingerprint from this app's log
with that operator. On the Linux router, they run the following commands
and approve only the matching fingerprint.

```sh
wbg router links
wbg router approve
wbg router links
```

Check that the incoming link is connected and approved. Send a direct
message in each direction to check delivery.

## Background mail

Under **Configuration → Background mail**, choose a mode, save and restart.
Keep **off** on the first start and whenever **Private network** is disabled.

| Mode | What the router allows |
| --- | --- |
| **off** (default) | Normal delivery of queued mail when devices reconnect. No background checks or copies. |
| **checks** | An authenticated device can ask whether it has waiting mail. |
| **copies** | The same check plus a download of up to 120 KiB of the device's sealed mail per request. The original stays queued for normal delivery. |

For either opt-in mode, use the private connection above. Each supported
Android phone must also opt in separately. The router cannot turn on
notifications or downloads for a phone. Checking or copying mail does
not mark messages as delivered or read.

### Resolve a separate mailbox setting

The app refuses to start if a restored profile also contains a Linux CLI
mailbox preference. Keep the app stopped and back up its data. Move only
`/data/wobbegong/wobbegong-router/router-mailbox-mode` to a protected
location outside the profile. Keep every `router-mailbox.id` file and the
mailboxes directory intact. Review **Background mail** before restarting.

## Storage and rates

Save and restart to apply changes. The default media limit is **64 MiB**
with **0 MiB** held back from new uploads. The reserve cannot exceed the
limit. Queued messages and database overhead use additional disk space.
New media copies expire after **24 hours** by default. Changing retention
leaves existing deadlines intact.

The router allows **256 KiB/s** for forwarding and another **256 KiB/s**
shared by media, directory reads and queued message delivery. Other traffic
can bring total host bandwidth above these allowances.

## Back up, update and restore

Include the app in a protected Home Assistant backup before updating.
The [cold backup setting](https://contributors.home-assistant.io/apps/reference/configuration/)
stops the app during backup. Protect the backup like the router's private
key. It includes the identity and stored traffic.

Replace the staged files with a trusted higher version in the same folder,
keeping the `wobbegong_router` slug. Check for updates and update in place
to keep `/data`. Check the fingerprint and settings after restarting.

If the profile is missing, networked startup refuses to create a replacement.
Stop and restore the app backup to recover that identity. Keep the original
instance stopped and verify the restored fingerprint before reconnecting.
Never run two copies of the same identity.
