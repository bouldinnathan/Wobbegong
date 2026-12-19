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
The packaged launchers disable additional relay discovery.

For a local-only launch, quit the running app and use
`/usr/bin/wobbegong --offline`. Desktop clients need no inbound firewall rule.
For a managed router, allow its chosen TCP port only from trusted LAN or VPN
peers. Press Enter at the upstream prompt to start a first relay. For a router
joining an existing network, enter the upstream host and compare its fingerprint.

Run this on the router as its service user to display the public fingerprint.

```sh
/usr/bin/wbg --data-dir "${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router" relay fingerprint
```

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
