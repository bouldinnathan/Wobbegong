# Wobbegong on Linux

Open Wobbegong from the application menu. Accept the suggested name or enter
your own and choose a vault passphrase. Keep your vault and passphrase safe.
Chrome, Chromium, Brave and Firefox can open the desktop window. You do not
need Thunderbird, Signal or any specific browser. Reopen the app from the menu
after a package upgrade.

If the browser asks for a code, run `/usr/bin/wbg ui access-code` as the same
user with the same vault options. This code expires in five minutes. For a
headless service with an explicitly selected vault, add `--service-vault`
before `ui`. Use `ui url` to get the current address. Tunnel the loopback
port over SSH for remote access. Never forward the browser interface publicly.
Allow browser session storage for pairing. If the window does not appear,
keep the launcher running and run `/usr/bin/wbg ui url` in another terminal.
Open the printed address locally. A new tab may need a fresh code. Video
range playback requires service workers. Keep the original browser account
vault and passphrase. Another device cannot reset them.

## Connect

Enter the relay hostname or IP in **Relay host** during signup or in **Mesh**.
Host-only setup uses TCP **19410**. Enter `host:port` for other ports, including
`host:8080` for older relays. A blank signup field creates a local account.
Compare the fingerprint with the operator before choosing **Trust and connect**.
On first use, anyone able to intercept the connection could offer their own
key. For a known relay you can supply the complete verified `host:port#key`.
Wobbegong remembers accepted keys and reconnects after unlock. If the key
changes, verify it independently before removing the old entry in Mesh.

Compare your contact safety codes separately before exchanging private data.
Enable **Require verified contacts** to block new DMs and attachments to
unverified contacts. The public build disables direct calls pending review.
The v0.1.2 launchers disable additional relay discovery.

To skip automatic connections once, quit the running app and use
`/usr/bin/wobbegong --offline`. You can still choose a relay manually.
Desktop clients need no inbound firewall rule.

## Automatic connections in development

With an updated client and router, leave **Relay host** blank. Unlock your
account and choose **Review nearby router**. Check the fingerprint with its
operator once. After you approve it, Wobbegong saves the key and reconnects
on future unlocks. If nothing appears, open **Mesh** and enter the host.
Your home internet gateway is only a Wobbegong router if it runs Wobbegong.

**Mesh** remembers your choices for the next launch. Quit and reopen
Wobbegong after saving. Use **Only routers I choose** to reconnect to your
routers without discovery. **Offline** disables mesh connections, including
manual connections. Separately, you can require two different routers for
outgoing routed messages. A DM waits in the local queue when a second
forwarding router is unavailable. Otherwise the app warns about reduced
privacy on a single router. These settings cover the mesh. Opening external
content or fetching media has separate privacy implications.

A client with no configured routers can send a short IPv4 broadcast
on UDP 19410 after unlock. A managed router on a private IPv4 address can
answer with its TCP port. Nearby devices can tell that Wobbegong is in use
and see local IP addresses. The packets contain no account name, key or
message. Do not forward UDP 19410 to the internet. If your LAN blocks
broadcasts, use the router host or a verified invitation. Pass
`--no-relay-discovery` to a managed router to disable replies.

There is no public router list. An administrator can provision a
[signed private router list](../../docs/PRIVATE_ROUTER_DIRECTORY.md) for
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

Run this on the router as its service user to display the public fingerprint.

```sh
/usr/bin/wbg --data-dir "${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router" relay fingerprint
```

To connect an independent router to another one later, run
`/usr/bin/wbg relay trust HOST` with the other router's hostname or IP.
After checking its fingerprint, copy the full returned address and key into
the `WBG_ROUTER_BOOTSTRAP` line in `~/.config/wobbegong/router.env`,
replacing `none`. If you set `XDG_CONFIG_HOME`, use that directory in place
of `~/.config`. Run `systemctl --user restart wobbegong-router.service`.

Use the same command with `status` instead of `relay fingerprint` to see
`mailbox_pending`, `mailbox_evicted_since_start` and
`mailbox_expired_since_start`. Counts refer to encrypted frames. A queue
expires after 30 days with no new frame for that destination. Only a
recipient receipt confirms delivery.

## Updates

Ubuntu and Debian use `sudo apt-get update && sudo apt-get install --only-upgrade wobbegong`.
Arch and Manjaro use `sudo pacman -Syu`, which upgrades the entire system.
Restart a running service after upgrading with
`systemctl --user restart wobbegong-headless.service` or
`systemctl --user restart wobbegong-router.service`. The headless vault
starts locked. Open the paired browser to unlock it again.

For setup, removal and release status see the
[public README](https://github.com/bouldinnathan/Wobbegong#readme).
