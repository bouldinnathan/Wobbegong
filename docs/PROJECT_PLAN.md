# Wobbegong delivery plan for everyday use

**First goal — two people using encrypted text on real devices.** Open the
installed Linux client, invite one friend, talk in both directions, close
the app and resume the same conversation. Send one message while the other
person is offline. It should arrive once and stay visible after restart.

[Linux v0.1.4](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.4)
includes signed APT, pacman and portable updates, router invitations,
DM delivery diagnostics and recovery tools. Start on a trusted LAN
or VPN. Keep the browser interface on loopback. Use a known relay and
non-sensitive messages during the experimental trial. No public port,
paid service, shared storage or automatic discovery is needed for this path.

From the repository root, run `./watch_coverage` (also `./watch-coverage`)
for progress, `./watch_coverage --list ROUTING` for the three routing rounds,
`./watch_coverage --list PATCH` for the Linux v0.1.3 checklist,
`./watch_coverage --list LINUX` for the four supported Linux installations,
`./watch_coverage --list DAILY` for the first session
and `./watch_coverage --plan` for this file. Mark a verified
result with `./watch_coverage --check DAY-01`. See the
[tracker guide](PROJECT_TRACKER.md) for implementation, publication and blockers.

### Active blockers

Run `./watch-coverage --blockers` to see each request and what it enables.
Some affect a single check while the rest of the task can continue. Remove
requests when resolved. Keep device addresses, codes and keys out of this table.

| Task or release | Who | Blocker | What would unblock it |
| --- | --- | --- | --- |
| v0.1.5 | Engineering | Publish the prepared development source | Push from a checkout with GitHub write access. Verify the published tree, then build and verify the signed Linux packages and notices on the release host before updating the feeds. |
| MOB-02 MOB-04 MOB-05 MOB-08 MEDIA-03 | Owner | Connect a real GrapheneOS phone | Connect the test phone by USB or wireless debugging and approve ADB on the phone. Tell me when it appears as an authorized device. Physical checks include reboot, Wi-Fi to cellular handoff, discovery, battery and thermal limits, video formats and hardware decoding. |
| MOB-01 | Owner | Select the Android trial signer | Identify the authorized signing environment and the previous signed APK if one exists. Keep the keystore and passwords there. A test device alone cannot authorize a signed release. |
| DAY-01 MEDIA-06 | Owner | Two Linux desktops with real screens | Make two Linux test computers available for menu launch, vault reopening and screen capture permission loss. A graphical Ubuntu VM can separately help with Firefox Snap pairing. |
| NET-07 STORE-13 BETA-03 | Owner | Independent router operators | Arrange willing operators for a private trial across separate storage and power supplies. Include an independent host for setup, backup and upgrade checks. Public recommendations still require the exposure review and load results. |
| NODE-10 PROD-08 | Owner | Home Assistant and NAS test hosts | Provide a disposable x86-64 Home Assistant OS VM with Supervisor and a test NAS for installation and upgrade checks. State which of Home Assistant and Linux ARM64 should be qualified for release. |
| PROD-01 PROD-05 | Owner | Independent review and incident owners | Identify the independent security reviewers and who will own signing, security reports and incident response before production. |
| MOB-02 MOB-03 MOB-07 | Engineering | Live device link verification | Provide a reviewed connection to a pinned test router for linked ARM64 phones. Standard builds require loopback and the direct lab build is x86-64 only. On a physical GrapheneOS phone, scan the approval, separate account ID, encrypted updates in 1, 4 and 16 parts, router invitation and revocation. Check automatic paging, foreground and scheduled delivery, offline reading and reconnection without ADB on an approved network. |
| DAY-06 MOB-07 | Engineering | One account on multiple devices | Repeat the 24-hour delivery check on independent physical hosts. Confirm the linked reply before starting the original, then check both desktops for duplicates. Repeat the emulator’s app vault rollback with a full physical phone backup after the owner and contact restart. Verify a physical Linux TPM. The single-disk cold boot without a TPM passed in KVM. |

### Linux v0.1.4 release

The public Linux package is **0.1.4-3** from
[`100fcc32`](https://github.com/bouldinnathan/Wobbegong/commit/100fcc32a20d156ca53b10bb11367a7585b7bb99).
It supersedes both private candidates. The signed release record covers
the installer and packages. The stable system and portable notices
require renewal within 30 days. See the [release guide](../packaging/wobbegong-secure-linux/RELEASE.md)
and [install and update commands](../README.md#updates).

The public installer installed the stable portable desktop in a fresh
temporary profile on Manjaro. A separate pacman database offered the
upgrade from `0.1.3-1` to `0.1.4-3`. The live APT package matched the signed
index and its extracted executable reported the release commit. Both signed
notices expire on 2027-01-20 at 18:06 UTC. The checks did not upgrade a
running host or repeat the earlier guest trials.

<a id="linux-v014-candidate"></a>

#### Earlier private candidates

Signed Linux packages `0.1.4-2` from
[`ddaabf539f6022071d5e4616296a42e980c44c7e`](https://github.com/bouldinnathan/Wobbegong/commit/ddaabf539f6022071d5e4616296a42e980c44c7e)
replaced the private `0.1.4-1` candidate. Five focused checks covered
[queued deletions and out-of-order edits](LIMITATIONS.md#product-and-platform-limits).
The DM trial used pacman on disposable x86-64 Manjaro with four isolated
networks.

Both routers upgraded from v0.1.3 and retained their identities. The
clients exchanged messages and read receipts on `0.1.4-1`, restarted
locked on `0.1.4-2` and reopened the same conversations. After a router
outage, the recipient saw the latest of two edits to a queued DM. Both
clients saw six messages in order across an outage, a rejected router key
change and a restart. The recipient then disconnected. The sender saw
**Stored remotely** for a seventh DM and locked the vault. The recipient
received it once after the mailbox router restarted. The sender unlocked
and the recipient receipt cleared the pending entry.

On isolated Debian 13.8 amd64, APT verified local copies of the signed
feeds and installed `0.1.3-1`, then upgraded to `0.1.4-2`. The router
kept running until a manual restart. It reopened with the same identity
on TCP 19410 and the specified 41 MiB limit and 17-hour retention.
The package checks and `dpkg --audit` passed. Uninstalling left the
router data in place. This trial used a disposable Linux namespace,
without a desktop, systemd session or public network.

### Linux v0.1.3 release check

The signed packages built from `0d8c678fa27c` passed the NET-28 trial on
an isolated Manjaro installation. Four network namespaces separated
the two clients and their routers. Each client could reach only its own
router. The outgoing router used a hostname on TCP 8080 forwarded to
TCP 19410. The test blocked new inbound connections to that router.

The trial upgraded from v0.1.2 one router at a time, preserved both
identities and identified the older peer. Both clients received all six
messages in order, including the queued messages after an outage and
after rejecting a replacement key. Delivery and read receipts worked
in both directions. Both router processes restarted.

On an Arch Linux VM a fresh signed v0.1.2 installation upgraded to
v0.1.3 through pacman. Declining the full system upgrade left the
machine unchanged. Accepting it migrated the old feed, and the separate
automatic update opt-in enabled the timer. Enter chose a private interface
and an independent router. A second machine connected on TCP 19410 using
only the host and a verified fingerprint. After a full OS reboot, the
same router identity, listener and update timer returned automatically.
The second machine connected again. Uninstall removed the test services,
timer, feed and package.

Headless pairing passed on Arch and with the signed Debian package on an
Ubuntu 26.04 VM. Both the default and a moved, explicitly selected vault
rejected reuse of a pairing code, restarted locked, reopened the same
account over SSH and released the vault lock on stop. The v0.1.3 installer
does not list Ubuntu 26.04.

Isolated Ubuntu 24.04 and Debian 13 systems both passed the v0.1.2 to
v0.1.3 APT upgrade. The installer migrated the old repository, enabled automatic
updates on request, preserved the choice on Enter and removed the
preference on opt-out. After removal and reinstall the original account
unlocked on both systems.

### Linux v0.1.2 release check

The signed tag and Linux packages identify source `41a3b2c85d45`. The
original indexes selected `0.1.2-1`. In an isolated Manjaro installation,
the router kept its identity through upgrade, removal and reinstall. Timer
enable and disable checks ran with systemd offline.

Four checks remain open in the release view.

- **DAY-01** — The menu entries started the published binaries in separate
  Manjaro and Ubuntu 26.04 guests. The CLI reopened a 0.1.1 account on
  Manjaro and created a fresh account on Ubuntu. Manjaro paired automatically.
  After the earlier Ubuntu file visibility issue, v0.1.3 created its private
  handoff file in Firefox Snap's shared directory. Headless Firefox Snap 155
  reached neither the pairing page nor a plain local test page. A graphical
  Ubuntu session and two physical devices still need verification. Ubuntu
  26.04 is supported by the v0.1.4 installer, which includes
  [local browser diagnostics](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-local-status).
- **DAY-06** — Restart, unlock and saved history passed. The
  [open-vault passphrase check](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-before-locking-your-last-open-vault)
  helps protect a user's last working session. An unlock with a valid
  passphrase and a mismatched chat identity left the test vault locked.
  [Replacing a lost browser](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#replace-a-lost-browser-on-the-original-host)
  still requires the original files and passphrase. The opt-in
  [native recovery menu](NATIVE_DEVICE_RECOVERY.md#start-from-the-applications-menu)
  can prepare or reopen a replacement on the configured Wayland desktop.
  It works with device-bound Linux profiles. Replacement enrollment for
  the regular browser account remains open.
- **REL-04** — Direct calls stay disabled in the public packages until
  independent review of the new session handling.
- **MEDIA-06** — Chromium and Firefox cleared channel screen sharing on
  stop, mute and peer leave with simulated capture. Check physical capture
  permission loss and stale frames across devices.

### What to work on next

1. **Keep public recommendations off.** The [exposure review](ROUTER_LINKS.md#public-exposure-review)
   limits the trial to trusted networks. Automatic first use passed on
   two guests with a private list. Independent operators and
   sustained-load evidence are needed before public recommendations.
2. Follow **Daily usability** in order. Fix the first thing that actually
   stops the conversation. Start using the private text path as soon as it
   works. Keep another way to contact the other person during the trial.
   An unfinished attachment or call check can stay open while you try text.
3. Finish the **remaining release** checks and request approval for a signed
   update. Protect account access and delivery first. If a call or capture
   path is unsafe, keep it disabled until fixed. Ship independent fixes early.
4. Work on **networking and GrapheneOS together** once two-router text works. A phone
   trial can use the same private router. Skip blocked work and proceed to
   the next independent step. Then follow phases 4–9 below.

These views select existing steps by ID or section in priority order.
They overlap. The full project counts each checkbox once. The first 84 IDs
remain in the plan. Added steps cover previously missing user journeys and
the approved design decisions. Earlier Alpha and publication milestones
stay on the [milestone board](PROJECT_TRACKER.md). A percentage measures
verified work in this plan, never elapsed effort or security assurance.

| View | Dashboard label | Steps in order |
| --- | --- | --- |
| ROUTING | DM routing updates | NET-19 NET-20 NET-21 NET-22 NET-23 NET-28 NET-24 NET-25 NET-13 NET-14 NET-26 NET-27 NET-16 NET-17 NET-18 NET-10 NET-07 NET-12 |
| PATCH | Linux v0.1.3 trial | NET-19 NET-20 NET-21 NET-22 NET-23 NET-28 NET-25 DAY-09 NET-01 NET-06 REL-07 REL-08 REL-10 REL-11 REL-12 REL-20 |
| LINUX | Linux install and update | REL-13 REL-14 REL-15 REL-16 REL-18 REL-20 |
| DAILY | Daily usability | DAY-01 DAY-09 DAY-02 DAY-03 REL-05 DAY-04 REL-06 NET-11 DAY-05 MOB-02 MOB-07 DAY-06 REL-03 |
| RELEASE | Linux release v0.1.2 | DAY-01 DAY-02 DAY-03 REL-05 DAY-04 REL-06 NET-11 DAY-05 DAY-06 REL-03 REL-01 REL-02 REL-04 REL-09 REL-17 NET-02 NET-08 DAY-07 DAY-08 MEDIA-06 REL-16 REL-19 |
| NETWORK | Networking | ROUTING NET |
| MOBILE | GrapheneOS and mobile | MOB-02 MOB-07 MOB |
| INFRA | Infrastructure | NODE STORE |
| FULL | Full project | ALL |
| READY | Production readiness | BETA PROD |

### How to close a step

Verify the affected outcome once in a representative setup. When it fails,
fix the cause and repeat only the affected path. After three failed attempts
change approach or report the blocker. Never mark an item complete just for
writing a plan, passing a library test or publishing a build. Record owner
decisions on the existing board. The plan breaks down B-01, B-02 and P-01.
[A-06](ALPHA_TRANSITION_REVIEW.md) covers the original Alpha candidate and
P-02 covers initial publication. Independent review remains open.
The [earlier checklist](https://github.com/bouldinnathan/Wobbegong/blob/v0.1.1/docs/PROJECT_PLAN.md)
records the recovery and publication history.

## DAY | 1. Everyday messages on Linux

- [ ] DAY-01 [implemented] Launch from the menu on two real Linux devices. Reopen an existing vault on one and create a separate test account on the other without overwriting data.
  In development builds signup requires a missing vault. Switching
  away and back, changing the name or editing the passphrase during
  a router check prevented a delayed approval from creating an account.
  A second account needs a [separate vault](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-which-vault-will-open).
- [x] DAY-02 [released] Start or select one trusted router without an upstream. Enter its host, confirm the fingerprint and reconnect after unlock. Show the route, default TCP port 19410 and any connection error.
- [x] DAY-03 [released] Exchange a one-use invitation and compare contact safety codes. Save both contacts. Confirm that a reused or revoked invite cannot add someone.
- [x] DAY-04 [released] Exchange encrypted text both ways. Check the right sender, message order, visible errors and a single copy of each reply.
- [x] DAY-05 [released] Show unread counts and a private notification while the conversation is closed. Open the right thread and clear the count when read.

  In development builds, a dialog covering a DM keeps it unread. Chromium
  showed Delivered on the other client until the recipient closed Account
  and Vault. The visible conversation then sent one Read acknowledgment.
  A delayed unread count from before the message arrived can no longer
  dismiss its notification while the dialog is open.

- [ ] DAY-06 [blocked] Restart locked and reopen the same history. Recover a disposable account from a trusted device and show what cannot be recovered without one.
  The [optional Linux tools](NATIVE_PROFILE_LAUNCHER.md#guided-first-device-setup)
  can set up a new native profile and reopen an original or recovered one
  with fresh authentication. Keep the original device and its keyring.
  Browser vaults still use a separate account format. This route cannot
  recover a browser account onto a different device.
  The regular client now stores a separate account-signed [local device
  key](../clients/wobbegong-secure/README.md#local-device-id-in-development-builds)
  in development builds. It keeps the existing WBG0 account and contact
  identities. The key lives in the same vault as the account secret.
  Prioritize one account on multiple devices (MOB-02 and MOB-07). Keep
  independent keys and verify device authorization and revocation before
  delivering messages. Clone detection is optional follow-up work.
  A confirmed device can [read selected conversations](../clients/wobbegong-secure/README.md#copy-selected-text-history)
  offline. The [Linux inbox preview](../clients/wobbegong-secure/README.md#receive-ordinary-texts-while-the-desktop-is-off)
  adds temporary access to new texts from one verified contact. Restoring
  the account still requires the original device.
- [ ] DAY-10 Optional follow-up — Detect a cloned vault trying to reuse an enrolled device’s identity. Warn the owner and stop unsafe sends without blocking a separately enrolled device on the same account.
  Use a disposable account on two independent hosts. Try the copied vault
  while the original is active and again after an offline interval. Verify
  that revoking the affected device prevents both copies from sending
  new messages after a restart or restore.
  Confirm that pairing another browser on the original host raises no
  clone warning. Document what can be detected only after reconnecting
  and how the owner can safely recover access.
- [x] DAY-07 [released] Send a picture, GIF and small file. Preview, reopen and download the original bytes. Show a clear error if a copy is unavailable.
- [x] DAY-08 [released] Collapse long encoded values to one line. Copy the full value deliberately and keep private codes out of logs and notifications.
- [x] DAY-09 [released] Match browser pairing to Wobbegong’s saved theme from the first frame. Fall back to the system light or dark setting. Use the app’s typography, spacing and controls. Check automatic and manual pairing in both modes, including the transition into the app, for any bright flash.

**Exit** — The DAILY view covers a working two-person text conversation,
an outage, safe restart and recovery. Share feedback from real use before
building new features. Attachment and screen-sharing fixes are in RELEASE.

## REL | 1. Reliability and Linux updates

Keep the Rust encryption engine and ciphertext-only relays. Resolve the
five priority findings below against the running application. The RELEASE
view names the first patch. The remaining installer and OS checks follow
in small 0.1.x updates, scoped to the systems and roles being changed.
Preserve existing installers, vaults, node identities and pins. Keep remote
browser access behind SSH. Review protocol changes independently.

- [x] REL-01 [released] Propagate failed directory writes in service.rs. Only acknowledge durable storage after commit. Retry without duplicating a record.
- [x] REL-02 [released] Bound relay_dht.rs by total and per-writer bytes and counts. Expire, renew and delete records, then reconcile usage at restart.
- [x] REL-03 [released] Isolate browser sessions in ipc.rs so another loopback port cannot reuse authority. Preserve one-use pairing and revocation.
- [ ] REL-04 [implemented] Replace fixed-epoch call keys in spaces.rs with fresh authenticated session keys. Retire old keys and obtain independent review.
- [x] REL-05 [released] Apply the selected contact verification policy to text, attachments and calls. Show the effective policy before sending.
- [x] REL-06 [released] Surface mailbox eviction, expiry and pending retries. Only a recipient receipt indicates delivery. Redeliver once after an outage.
- [x] REL-07 [released] Replace private template substitutions with explicit public package profiles. Match installed help and launcher defaults to each role.
- [x] REL-08 [released] Correct the v0.1.0 headless notes, move private build instructions out of the quick start and give OS-specific prerequisite fixes.
- [x] REL-09 [released] Check privileges, session readiness, locked or ambiguous vaults and shadowed launchers before setup. Give a usable pairing fallback.
- [x] REL-10 [released] Preserve role, keys and settings on feed migration. Simulate cancellation, invalid signatures and failed refresh without breaking unrelated updates.
- [x] REL-11 [released] Show effective update settings, last result and running versus installed versions. Offer safe restart choices and warn about vault locking.
- [x] REL-12 [released] Remove only project services, timers and feed entries on request. Preserve data by default and document separate permanent deletion.
- [x] REL-13 [released] Verify fresh install and upgrade on Ubuntu 24.04, including APT migration and update preferences.
- [x] REL-14 [released] Verify fresh install and upgrade on Debian 13, including removal, reinstall and same-account unlock.
- [x] REL-15 [released] Verify fresh install and upgrade on Arch Linux, including pacman migration and full-system upgrade consent.
- [x] REL-16 [released] Verify fresh install and upgrade on Manjaro, including timer changes, removal and preserved node identity.
- [x] REL-17 [released] Check Firefox and Chromium launcher pairing, a second browser, cancellation and manual recovery without leaking codes.
- [x] REL-18 [released] Check headless pairing on both package families with default and selected vaults. Restart locked, unlock over SSH and release the vault on stop.
- [x] REL-19 [released] Update PRIVACY.md and SECURITY.md. Link shipped capabilities to the exact release, including discovery limits, repair, streaming and disk use.
- [x] REL-20 [released] Make Enter accept a working default at every Wobbegong router prompt. Show plain-language examples and let users correct mistakes. On a fresh host with a usable LAN address, verify a second client can connect on TCP 19410 after setup and after reboot without an account or a manually entered address.

### Router setup examples for REL-20

1. **Which address should people use to reach this computer?** Suggest the
   primary LAN address and list other LAN or VPN choices by name. For example,
   “Press Enter to use this computer’s Wi-Fi address, 192.168.1.50, on TCP
   port 19410. To change the port, enter 192.168.1.50:20000.” Explain that
   the home router’s address is only appropriate if Wobbegong is running
   on that device. Catch unassigned addresses and `0.0.0.0` before changing
   packages. If no safe interface is available, start in “Waiting for a
   network” and retry when one appears. Offer manual selection. Never
   silently bind to every interface or open a firewall port.
2. **Do you already have another Wobbegong router to connect to?** For
   example, “Enter its name or address, such as 192.168.1.60, or press
   Enter to start independently.” Until permanent routers are available,
   Enter starts a local router with no upstream. For a custom host, show
   the fingerprint for comparison. If the host is unreachable, runs a different service
   or fails verification, explain the problem. Offer retry, edit, start
   independently or cancel. Never silently trust a changed key.
3. **When starting independently**, explain that people can connect
   directly using the displayed address and fingerprint. This router
   waits for connections and will not automatically find another network.
   Show how to add a trusted router later. Distinguish “Listening” from
   “Connected to another Wobbegong router” in the final status.
4. **Once recommended routers are available**, offer “Connect automatically”
   by default on fresh installs. Show the recommended choices, custom host,
   independent and private options before contacting a public router.
   Honor the saved choice on restart and upgrade. Existing independent
   installations stay independent unless the operator opts in.

Keep operating system authorization separate. A blank answer must never
approve a host-wide upgrade or enable unattended system upgrades. Keep
the existing update preference when the user presses Enter.

**Exit** — Storage failures are visible and retries are safe. Verify the
upgrade from the preceding release without losing access to the same vault.
Include the outstanding 0.1.0-2 to 0.1.1-1 upgrade in the installation checks.
Stop an affected rollout on data loss, credential exposure, wrong-key
connections, broken updates or unusable startup. Obtain owner approval
before publishing. Recheck only affected failures.

## NET | 2. DM routing and automatic networking

### Round 1 — Reliable two-router DMs (target v0.1.3)

In v0.1.2 an incoming router connection alone does not establish a
forwarding path back to that router. A delayed DM eventually received a
read receipt after a second router became reachable. The available evidence
does not establish whether the message or its receipt was delayed.
Track the two directions separately. Version numbers below are planning
targets. Publishing a signed update still requires owner approval.

- [x] NET-19 [released] Let two approved routers use one authenticated connection for encrypted forwarding in both directions, whichever router opened it. Support a router behind NAT without a new inbound port. Bind permission to the verified router and live session. Reject client-only connections, wrong keys and revoked permissions.
- [x] NET-20 [released] Exchange only the verified route information needed for DMs and receipts between approved routers. Refresh stale contact routes after a reconnect, address change or primary switch. Reject expired or replayed updates and keep private routes inside their mesh.
- [x] NET-21 [released] Wake queued messages and receipts as soon as an approved route returns. Preserve order across outages and restarts, suppress duplicates and back off when no path works. Keep strict, offline and private routing choices intact.

  Development builds also [retry after a client restart](ROUTER_LINKS.md#if-a-message-is-still-pending)
  once an unlocked vault and the first usable router tunnel are both
  available. Locally queued DMs and pending receipts can resume early.
  A message already forwarded or stored keeps its normal retry schedule.

  Development clients also support [overlapping home networks](ROUTER_LINKS.md#if-messages-only-travel-one-way).
  Two isolated LANs used the same private address and port with different
  router keys. The invitation previously stalled. The approved session
  carried DMs, delivery and read receipts both ways. Revocation left the
  next message queued until reapproval delivered it once.

  In development builds, [adding a backup](ROUTER_LINKS.md#add-a-backup-without-switching-routers)
  preserves the primary return address and the saved router order.
  Selecting a different Home or choosing **Make primary** still switches
  the route. An unlinked primary can leave a receipt waiting even if
  the message arrived. After two unlinked additions and one outage, the
  original router carried a single DM each way with delivery and read
  receipts. Chromium checked cancellation, first-use approval and an
  intentional primary switch.

- [x] NET-22 [released] Negotiate forwarding support with older routers. Preserve compatible routes and queued messages. If a required feature is missing, identify which router needs an update without silently changing trust or privacy settings.
- [x] NET-23 [released] Pass the six-step, two-router check in `./watch_coverage --plan`. Confirm encrypted DMs and receipts both ways, one copy after an outage and automatic recovery after both routers restart. Each client must use only its own router.
- [x] NET-28 [released] Repeat the two-router DM check on installed packages across separate networks. Router B dials a verified hostname and forwarded port for router A while A's client uses its LAN address and TCP 19410. Require messages and receipts both ways with no inbound port on B. Keep messages queued on a key mismatch.

**NET-23 acceptance check** — Use one bounded run with disposable accounts.
The existing single-router result in NET-11 remains valid for that setup.

1. Connect client A only to router A and client B only to router B.
   Prevent either client from reaching the other router directly.
2. Let only router B initiate the link to router A. Confirm that both
   routers authorize forwarding over that same connection.
3. Exchange encrypted DMs both ways. Check order and recipient delivery
   receipts. Mark a message read and confirm the receipt travels back.
4. Disconnect router B, send a DM and confirm the sender shows it pending.
5. Restore connectivity. Confirm automatic retry, exactly one visible copy
   and a recipient receipt. Check that the pending entry clears.
6. Restart both routers and exchange another DM in each direction. Require
   no manual reconnect, extra port forwarding, key re-entry or direct
   connection to the other person's router.

**NET-28 field check** — The local process test cannot establish whether
the installed services work through address translation. Use one isolated
two-network trial with disposable accounts. Upgrade one router at a time,
check which side needs updating, then follow the six steps above. Inspect
both ends with `wbg router links` and [verify approval](ROUTER_LINKS.md).
Record separately when each message arrives and when its receipt returns.
Check that changing the upstream key stops forwarding until the operator
verifies the replacement. Leave real firewalls and user conversations alone.

### Round 2 — Delivery status and recovery (target v0.1.4)

- [x] NET-24 [released] Show queued locally, forwarded, stored remotely, delivered and read as distinct DM states. Require a storage acknowledgment for remote storage and authenticated recipient receipts for delivery and read. Explain when no route exists or a router is incompatible and suggest the next action.
- [x] NET-25 [released] Add Network Diagnostics showing connected routers, who initiated each link, which directions can forward, pending DM counts, retries, last success and failure reasons. Distinguish waiting for a path from waiting for a receipt. Exclude message contents, keys, tokens and private contact details.

Reuse the receipt rules in REL-06 and the router counters in NODE-03 and
NODE-07. A successful socket write alone cannot confirm storage or delivery.

The NET-24 development check disconnected the recipient, verified a storage
confirmation in the conversation and pending queue, locked the sender to
prevent retries and restarted the mailbox router. The recipient received
the saved DM before the sender unlocked. A verified receipt then cleared
the pending entry. This feature requires updated routers and a sender
running a build newer than v0.1.3.

Development builds also flag [DMs held by strict routing](ROUTER_LINKS.md#if-a-message-is-still-pending).
A client records the time of an attempted send if it shared the recipient's
router and had no eligible second router. Network diagnostics, Pending
messages and `wbg doctor` distinguish that case from a missing receipt.
One local connection alone never triggers this warning.

### Round 3 — Automatic mesh formation (target v0.2.0)

The [private router guide](PRIVATE_ROUTER_DIRECTORY.md#run-a-router-with-a-private-list)
describes authenticated introductions and outbound-only helpers on
development builds. Four router processes ran as two separate groups in
an isolated network. Both helpers could make outgoing connections while
new inbound TCP connections were blocked. Each upstream approved a return
path. Withdrawing one list disconnected that helper while the other group
kept its route. User and device membership controls are tracked separately.

- [x] NET-26 [released] Route encrypted DMs and receipts across at least three approved routers. Choose a healthy path automatically and fail over when a middle router disappears. Preserve ordering, avoid duplicates and queue when no permitted route remains.
- [x] NET-27 [released] Prevent routing loops and excessive forwarding. Limit hops, repeated traffic, queue size and forwarding rate. Check a cyclic mesh and confirm ordinary traffic can still pass without exposing message contents.

The development build rejects repeated router identities, including aliases,
and immediate reversals on a live link. Each forwarded frame must be
smaller than its enclosing frame. A relay checks a ten-second window
of up to 8,192 sealed frame fingerprints in memory. It drops exact replays
and applies per-link and shared forwarding limits. In a three-router cycle
an exact replay was dropped at the first router and a fresh DM frame
reached the recipient.

With [signed middle routers](PRIVATE_ROUTER_DIRECTORY.md#use-a-backup-path-for-dms),
two strict clients each stayed on their own router. Encrypted DMs and
receipts crossed a third router in both directions. A backup took over
when that router stopped. With both middle routers down, two DMs queued.
Restarting the backup woke both before the scheduled retry and delivered
them once in order. An offline DM showed remote storage until the
recipient returned and confirmed delivery. This was a local development
trial. The v0.1.3 release and the two earlier v0.1.4 candidates used the two-router path.

The [private profile guide](PRIVATE_ROUTER_DIRECTORY.md#restrict-a-profile-to-specific-routers-and-devices)
describes the development build's router and device controls. A block
closed existing links and followed the same key to a different IP.
Anonymous submissions and blocked mailbox writes failed. Allowed
traffic succeeded. Losing the policy denied access across restart.
The [managed group trial](PRIVATE_ROUTER_DIRECTORY.md#run-a-managed-group-pilot)
used two enrolled accounts, a private router and an outside personal
profile on loopback. It delivered encrypted text and receipts both ways.
Both profiles rejected cross-group invitations, even after removal of
the compatibility hint. A suggested outside router received no bootstrap
requests. Losing the router kept a DM queued. Revoking a device closed
its link and prevented delivery after restart while preserving history.
Linux administrators can [prepare and review group files](PRIVATE_ROUTER_DIRECTORY.md#set-up-a-group-without-editing-json)
without writing JSON. Clients export an enrollment line. Routers receive
only device and router keys. Local blocking requires a confirmed public key.
This is a development pilot with manually distributed membership files.
The [public exposure review](ROUTER_LINKS.md#public-exposure-review)
keeps the trusted-network restriction in place. It documents metadata,
resource limits, emergency shutdown and remaining operational checks.
No public list, automatic firewall change or internet rollout is approved.
Independent and private installations must keep working without a public list.

### Existing network capabilities and remaining work

The development client includes [new request limits](../crates/wbg-daemon/README.md).
The initial limits are 10 per rolling hour and 50 per rolling day. In
**Account and Vault → New requests**, set either to zero for invitations
only. Blocking a sender overrides personal invitations. Existing chats
and membership updates continue. The limits and counters stay in this vault.
Routers enforce separate byte limits without an account ledger.

In development, [Mesh and the CLI](ROUTER_LINKS.md#change-a-clients-trust-in-a-router)
separate a temporary disconnect from forgetting a saved approval or blocking
a key across restarts. A changed key requires separate review at the same
address. The original pin and live tunnel survived a failed replacement
in the loopback trial. The browser allowed cancellation and required both
fingerprints to be checked before a successful change.

The development build shows nearby routers for review and reconnects to
approved keys. A provisioned [signed private list](PRIVATE_ROUTER_DIRECTORY.md)
can connect fresh clients automatically. Two local clients exchanged encrypted
text both ways. A standalone router never chooses an upstream from LAN replies.

NET-12 passed on separate Arch Linux and Ubuntu 26.04 guests using fresh
profiles and the unpacked Linux v0.1.3 packages. Each paired browser accepted
Enter with the suggested name and an empty host after setting a passphrase.
Both clients rejected the wrong key for the first router, connected to the
second by its exact key and saved neither pin. An expired list closed the
connection, showed the reason and left LAN search available. Replacing the
list with a valid one restored service through the first router without
another click. The guests used private test operators. This check adds no
Ubuntu installer support or public recommendations.

In an isolated Linux network the client found a router over UDP 19410,
connected over TCP 19410 after approval and reconnected after a process
restart with discovery disabled. A separate Arch host reboot preserved
the router identity and the client reconnected on TCP 19410.

- [x] NET-01 [released] Persist offline mode and routing privacy choices. Block silent single-relay fallback in strict mode and label degraded routes otherwise.
- [x] NET-02 [released] Add retry, change port, invitation and offline choices. Show lock, approval, direct or relayed connections, pending messages and recovery.

  In development builds, opening Mesh keeps the saved Home port, including
  TCP 8080. New hosts and pinned invitations without ports use TCP 19410.
  A failed Home selection no longer falls back to a peer connection.

- [x] NET-03 [released] Separate disconnect, forget, block and verified key replacement. Keep old trust and queued data if replacement fails.
- [x] NET-04 [released] Include a pinned address in router invitations. Refuse mismatches and unknown unattended hosts until approved.
- [x] NET-05 Enforce connection-bound permissions. Expire and withdraw public handles and explain residual metadata visible to operators.
- [x] NET-06 [released] Separate discovery, key verification and admission. Bound peer selection and let optional LAN discovery fail without blocking other routes.
- [ ] NET-07 Publish a signed, expiring list of ready-to-use routers from independent operators. Include verified identities and addresses. Check availability, rotate keys and remove revoked or expired entries. Keep the first-router path usable without the list. Development builds provide [offline signing and local validation](PRIVATE_ROUTER_DIRECTORY.md#prepare-a-private-list-offline) for private lists only.

Development clients and routers show [private list diagnostics](PRIVATE_ROUTER_DIRECTORY.md#understand-a-private-connection-problem).
The summary separates time validity, policy exclusions, live tunnels and
recent connection failures. The client and router CLI identify failed
entries by position in the signed list while omitting addresses and keys
from the summary. Local trials covered a wrong router key alongside
a working DM route, replacing the list and excluding all destinations.
The [local router check](ROUTER_LINKS.md#if-messages-only-travel-one-way)
looks for live upstream tunnels and identifies incoming links waiting
for approval. It does not contact peers or change permissions.
Independent public operators and sustained availability checks are still needed.

  The Linux development CLI can [rotate a private list signer](PRIVATE_ROUTER_DIRECTORY.md#rotate-a-private-directory-signer)
  with the profile stopped. A signed replacement must be newer than the
  current issue. An interrupted key change leaves mismatched files unusable.
  A [signed withdrawal](PRIVATE_ROUTER_DIRECTORY.md#withdraw-all-recommendations)
  disconnected the last temporary router and survived a restart while a
  separate profile stayed connected. In development builds, the
  [last accepted issue](PRIVATE_ROUTER_DIRECTORY.md#protect-against-restoring-a-withdrawn-list)
  stopped a still-valid earlier list from returning after a partial
  restore. The transit record rejected a retired publisher without
  affecting the primary list. The client snapshot included both records.
  A complete rollback still needs an independent freshness check.
  Mesh and the CLI now distinguish [temporary selection from saved trust](PRIVATE_ROUTER_DIRECTORY.md#choose-a-temporary-or-saved-router).
  A permanent save requires a matching live connection, a current
  recommendation and explicit confirmation. Saving can disconnect other
  recommendations and keeps the key after withdrawal.
  The development CLI also offers an [explicit private reachability check](PRIVATE_ROUTER_DIRECTORY.md#check-whether-listed-routers-answer).
  It requires an installed issue, checks the permitted primary list by
  position and keeps the offline validation command separate. Public
  operators, independent availability checks and distribution remain open.

- [x] NET-08 [released] Schedule retries per peer with jitter. Suspend discovery offline, cancel it on shutdown and resume when connectivity returns.
- [x] NET-09 Respect IP disclosure preferences in direct connections and NAT traversal. [Evaluate authenticated UDP alongside TCP](TRANSPORTS.md#development-daemon-transport-decision-net-09). Preserve ordering on relay fallback and handoff.
- [x] NET-10 Review public exposure, metadata, abuse limits and operator shutdown before enabling internet routing. Leave firewall changes to operators.
- [x] NET-11 [released] Exercise two clients and one router on default and custom ports. Cancel, approve, restart, reject a changed key and deliver queued text once.
- [x] NET-12 [released] In automatic mode, connect two fresh installs through a healthy recommended router by pressing Enter. Verify its identity before use. Try another approved operator on failure. If none qualify, keep local routing available, show the reason and retry later.
- [x] NET-13 Start a router independently, then discover more routers through authenticated introductions. Join a second private mesh without sharing routes between groups. Make first-discovery celebrations optional.
- [x] NET-14 Support outbound-only helpers and isolated LANs without port forwarding. Mark reachability separately and keep private traffic off unapproved paths.
- [x] NET-15 [released] Let recipients set hourly and daily limits on unsolicited requests. Bound relay traffic separately. Preserve valid personal invitations and explicit blocks without public identity tracking.
- [x] NET-16 Give each mesh its own router and node allowlists and blocklists based on verified identity. Blocks take precedence. Close blocked sessions and enforce the same rules on incoming and outgoing connections, saved peers, discovery and retries. Check that a change of IP address cannot bypass a block.
- [x] NET-17 Pilot an optional private mesh for a company or group. Enroll approved routers, devices and users through a trusted invitation or managed profile. Reject outsiders by default. Enforce membership at endpoints and routers for messages, invitations, forwarding and storage in both directions. Support revocation and keep personal profiles separate.
- [x] NET-18 Verify private isolation with two company members and an outside node. Check internal delivery, outside contact in both directions, a public route suggested by a member, a revoked device and a restart. When all private routers fail, queue messages or show an error. Never contact public discovery, publish private records, bridge meshes or fall back to public routes.

**Exit** — Two users on different routers can exchange encrypted messages
and receipts after an outage without trusting an unknown key, changing
their own router settings or silently weakening their privacy choices.

## MOB | 3. GrapheneOS alongside networking

Stock Android and GrapheneOS share [one Android app](../clients/wobbegong-android/README.md#try-an-existing-account-on-an-android-phone).
Start with one account on two independently keyed installations. Exercise
the link and delivery workflows on Linux and the emulator before qualifying
a physical GrapheneOS handset. Deliver a signed messaging build before
broad Android work. This can proceed while
NET is active. Neither automatic public discovery nor a storage market is
needed for the phone trial.

The development [Android foreground trial](../clients/wobbegong-android/README.md#connect-a-phone-to-a-known-linux-router)
can opt into a pinned router after a restart. The daemon test used a second
loopback address and two separate accounts. Trial signing, physical device
testing and background delivery remain open.

The disposable GrapheneOS emulator is reachable through ADB on its host.
Android 17 (API 37, x86-64) booted with Vanadium WebView and resolved
the system file picker for opening and saving files. Use a test APK for
the app checks in MOB-01, MOB-03 and MEDIA-13. Physical phone checks remain open.

- [ ] MOB-01 Ship a signed Google-independent APK with version detection, an authenticated update path and failed-update recovery.
- [ ] MOB-02 [implemented] Link a real GrapheneOS phone to the same account as the desktop by QR code. Confirm both devices, recover selected history and revoke a lost device.
  The [shared client preview](../clients/wobbegong-secure/README.md#link-a-second-device-in-the-app-preview)
  and [Linux CLI](../clients/wobbegong-secure/README.md#link-a-second-device-in-the-linux-preview)
  use the same signed requests and approvals. The app asks for the owner's
  passphrase before approving a device and can renew an expired request.
  **Show device ID separately** displays eight groups and a separate QR
  code on the new device. The original desktop accepts the typed groups
  or a trusted reader’s text and asks for a full comparison after a scan.
  Two Chromium profiles on disposable Ubuntu verified the QR contents,
  reset of confirmation after a request edit, rejection of a mismatched
  ID and removal of the ID code after linking.
  On Android, [scan the account ID separately](../clients/wobbegong-android/README.md#scan-a-desktop-approval-or-revocation)
  from the original desktop. The phone asks for a full ID comparison
  before confirmation. On disposable Ubuntu, two Chromium profiles and
  an independent QR reader verified the separate account code, clearing
  it on close, confirmation, restart and revocation. The vault rejected
  another valid account ID and kept the request usable. Java and UI
  checks rejected swapped codes and stale scans. GrapheneOS 17 emulator
  APK `88274e24de25` displayed separate request and device ID codes
  decoded by a local reader. Its installed scanner accepted the desktop
  approval and separate account ID from injected QR images. Optical
  capture on a physical phone remains open.
  After sharing history, the desktop can show a [separate router invitation](../clients/wobbegong-android/README.md#scan-the-shared-router).
  Scanning fills an empty router field for shared sync or inbox setup.
  The phone also accepts a router invitation for selected active
  inboxes or a reply in one ready chat. UI checks rejected stale
  grants, changed selections and scans that would clear a draft.
  On GrapheneOS 17 emulator APK `ef7b56e638d2`, the driver opened
  the camera after renewal and fed the desktop QR image to the
  installed decoder. The reply form cleared its previous passphrase
  and consent. The contact confirmed the send using the scanned
  route. Optical capture and grouped inbox scans remain open.
  Java and UI checks rejected malformed addresses and keys, a changed
  device or chat selection, and scans for unrelated actions. Confirming
  still requires a passphrase and fresh consent.
  The desktop shows one QR display at a time. In a focused Chromium
  check at 320 and 375 pixels wide, switching stopped paging and
  reopening the copy returned to part one. The complete router address
  and key fit without scrolling.
  **Confirm and request a one-time copy** prepares an update request
  only after the link succeeds. A focused Linux test rejected another
  account and a replay, then imported the requested device list.
  Link-only confirmation stays the default. Two Chromium profiles
  checked the first request QR, the original desktop’s selection of
  just that device, and replacement of the request after restart.
  GrapheneOS 17 emulator APK `1b9cf6838f4b` requested the first
  copy during confirmation. The original desktop selected only that
  device, then the phone imported the two chosen contacts.
  **Reopen pending request** retrieves the same signed code on the
  linked device. A focused Linux check covered replacement, wrong
  passphrase, contact-bound continuation, the original 15-minute
  deadline, failed and successful import, and revocation. UI checks
  kept a pasted copy intact, cleared a mismatched contact and hid the
  previous QR while a replacement request was being made. In two
  Chromium profiles on disposable Ubuntu, the linked device reopened
  the exact first request after restart, then requested and imported
  a replacement. GrapheneOS 17 emulator APK `1a4518fd9aa5` reopened the
  same signed two-chat request after a forced restart.
  **Continue pending update** points back to an unused
  request after restart. The linked directory returns only its deadline.
  Focused Linux and UI checks covered expiry, clearing the code and QR,
  and removal of the reminder after import. On GrapheneOS 17 emulator
  APK `97941a8ec146`, the reminder reopened the same request. The phone
  decoded 16 encrypted frames and the separate router invitation from
  injected desktop images. The scanned router worked over ADB reverse.
  After interrupted sync and restart, each selected chat held its 15
  expected texts in order, once. The QR display switching and wrapping
  changes above came after this build.
  [Revoking a link](../clients/wobbegong-secure/README.md#revoke-a-device-link)
  on the original vault blocked reapproval after restart and left another
  device approved in a three-store Linux CLI test. A linked device can
  verify a signed notice manually or during shared history sync. The Linux
  CLI transferred selected verified conversations using a signed, expiring
  request. A different device and a repeat import were rejected. The
  [device list](../clients/wobbegong-secure/README.md#check-a-device-list-after-restoring-a-backup)
  can also be updated without replacing saved history. A two-profile
  Chromium test on disposable Ubuntu decoded the request, approval
  and revocation QR codes, reopened the linked profile, imported the
  signed device list and applied the withdrawal. The
  [installed Android test](../clients/wobbegong-android/README.md#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
  decoded the emulator’s QR with an external reader, confirmed the link,
  imported a verified conversation, reopened after backgrounding and
  applied a signed revocation. Reopening the link still showed it as
  revoked and hid the inbox and history. The [Android scanner](../clients/wobbegong-android/README.md#scan-a-desktop-approval-or-revocation)
  fills the approval or revocation field for review. APK `476cfa9ef1d4`
  received camera frames on the GrapheneOS emulator and stopped on
  backgrounding. The driver fed desktop QR images to the installed
  decoder and verified both forms through confirmation. Check optical
  capture from a real screen and independent delivery on a physical phone.
- [ ] MOB-07 [implemented] Use one account on multiple devices. Sync contacts and authorized conversations. Send and receive with the desktop switched off and recover missed messages exactly once.
  **Current preview.** Standard Android builds need a loopback test
  router for linked inboxes. For a phone, keep ADB reverse and the
  router on a host that stays up when the original desktop shuts down.
  Keep the original vault on the desktop. Link each
  fresh installation separately, [share selected chats](../clients/wobbegong-secure/README.md#set-up-shared-history-in-the-app)
  and [approve an inbox](../clients/wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app)
  per contact and device for delivery while the desktop is off. History
  sync needs the original unlocked. Inbox access expires and requires
  renewal. Contacts can keep delivering queued copies until they receive
  a revocation or the grant expires. On Linux and the GrapheneOS emulator,
  restoring just the linked database keeps the device locked if its
  encrypted withdrawal survives. [Link this device again](../clients/wobbegong-secure/README.md#link-this-device-again-after-revocation)
  requests a fresh ID and requires new approval.

  **Restoring the entire app vault.** On the GrapheneOS 17 emulator,
  [`--restore-profile`](../clients/wobbegong-android/README.md#test-a-linked-inbox-on-a-disposable-x86-64-emulator) restored
  old saved messages and a locally confirmed link. After the owner and
  contact restarted, a new contact text reached the owner alone. A reply
  from the restored phone stayed pending and reached neither desktop.
  The inbox had time left. Shared history sync locked the phone again
  and the lock held through an offline restart. This used ADB reverse
  with both Linux apps on one Ubuntu host.

  **Still open.** Verify delivery and catch-up on a physical GrapheneOS
  phone without ADB, repeat the full day on independent hosts and check
  that a full phone restore cannot resume delivery after revocation. See the
  [active blockers](#active-blockers) for the hardware checks.

  [Use an existing account on this device](../clients/wobbegong-secure/README.md#link-a-second-device-in-the-app-preview)
  appears above the account forms when the original vault is absent.
  Pressing Enter in the device passphrase field reopens the directory
  without showing messages. Enter in the confirmation field requests a
  new link. Chromium checked both actions and the minimum length. The
  UI test confirmed that opening the panel clears the signup passphrase
  and cancels an unfinished router preview before it can create an account.
  Private inbox clients can now open a blank device sign-in on startup.
  The hint reports the presence of saved link files only. Unlocking
  still checks whether the link is pending, confirmed or revoked.
  At 375 pixels, Chromium on Linux reopened a pending profile without
  displaying either ID. An ordinary paired browser received no hint.
  The Android UI fixture checked that a saved profile hides first-time
  enrollment, a manual close survives refresh and an original vault
  takes precedence. The installed GrapheneOS 17 emulator app on
  `89d3f77a06db` reopened the blank sign-in after a cold restart
  with enrollment hidden, the passphrase field focused and both
  IDs and saved texts hidden.
  Enrollment now precedes saved-message controls. A UI check created
  and closed a pending request before status refresh, then reopened a
  blank sign-in with no request code or ID. Both private clients hid
  enrollment. An ordinary browser received no saved-link hint.
  Pending links show the deadline from the signed request. At 899
  seconds reopening kept the same ID. At 900 seconds renewal changed
  the ID and the vault rejected the original approval. The UI clock
  check hid the expired codes, cleared the passphrase and returned to
  sign-in without submitting a request.
  **Read saved activity** is available during normal private Linux and
  Android sign-in, even without an alert. The UI fixture checked both
  clients and denied the shortcut in a generic browser. At 320, 375 and
  1024 pixels, Chromium kept Enter on the directory and exposed the
  separate text and reply options on demand without horizontal overflow.
  If more than one chat has updates, select a chat first. When it has
  both new texts and unseen linked replies, **Read oldest activity**
  opens the page with the earlier reminder. The UI check covered a
  second page and an unread chat left alone. A Linux router test with
  two saved chats rejected missing, stale and conflicting selections
  and opened the chosen chat offline without clearing the other one.
  On the GrapheneOS 17 emulator, APK `ef7b56e638d2` hid both account
  forms, cleared the signup passphrase and linked the phone to the
  existing account. The phone reopened the link after importing history.
  [Share linked replies while the original is off](../clients/wobbegong-secure/README.md#share-linked-replies-while-the-original-is-off)
  requires a separate choice for 15 minutes, 24 hours or 24 hours plus
  15 minutes from the request. Setup always closes after 15 minutes.
  Each participating inbox requires
  matching consent from the linked device, original and contact for the
  same signed device list, conversation and router. The contact queues a
  copy and the receiving device verifies the original approval and the
  sending device’s signature. A four-profile Linux check with the original
  closed delivered a 2,048-byte reply to the opted-in tablet. The ordinary
  inbox and the device on another router received no copy. Checks covered
  replay, restart, a held draft, expiry, revocation and a deletion before
  the first full sync. The tablet discarded a reply already in transit
  when it learned of the phone’s revocation before the contact did.
  Receiving devices label a verified reply **You · Another linked device**.
  The label stays local. Linux checks covered signed copies arriving
  before and after history, restart, replay, edits and deletion. UI checks
  kept the label on the correct outgoing text when reopening a saved page.
  **Read linked replies** opens the oldest unseen verified reply on the
  selected device. The encrypted vault keeps reminders across restarts
  until their page opens or a signed update removes the verified copy.
  Incoming unread counts stay separate.
  [Reopen and read linked replies](../clients/wobbegong-secure/README.md#find-a-saved-conversation)
  uses one passphrase when only one chat has unseen linked replies.
  The vault checks the selection again while opening the page. Linux
  checks covered stale reminders, conflicting choices and preserving
  incoming texts. UI checks covered both private clients, two chats
  with the same name and a sealed copy opened on first unlock.
  On the GrapheneOS 17 emulator with APK `ef7b56e638d2`, the first
  offline unlock opened the linked Linux reply and cleared its
  reminder. Only that reply carried the other-device label.
  Linux checks with the lab feature enabled saved a verified reply once,
  kept a draft queued and suppressed repeat reminders on replay.
  On the GrapheneOS 17 emulator, [lab APK `f81fc1dcf598`](../clients/wobbegong-android/README.md#previous-test-build-results)
  saved a Linux reply automatically with the original app closed. The
  reminder survived two offline unlocks and cleared when the page opened.
  The phone received a later contact text over Wi-Fi and restarted
  without duplicates. Linux removal paused
  sharing. The phone renewed access and sent again. The test used a
  private pinned router, day-long grants exercised immediately and
  no manual job start. Physical verification remains open.
  In [a saved chat](../clients/wobbegong-secure/README.md#use-the-inbox-from-a-saved-conversation)
  or contact search, **Wait for texts** prepares a receive-only check
  for just that chat on its saved router. Focused UI checks covered
  expiry, clearing old consent and keeping other chats unselected.
  After a single send or check, the same shortcut keeps the router
  used for that exchange. UI checks rejected a changed contact or
  router, ignored a different saved route and required fresh consent.
  The reviewed conversation stays visible during a single-chat wait.
  Focused UI checks covered a saved page, a sent reply, clearing on
  contact or router changes and replacing the page with the new result.
  **Write a message** and **Reply from this device** can also offer
  the matching history router for one active inbox after reopening.
  The UI check kept the saved page and draft together, required fresh
  consent for sending or queuing and blocked expired or paused access.
  Changing recipients cleared the draft. GrapheneOS 17 emulator APK
  `390a9594adfd` sent a direct reply from the directory and retained
  the saved page when choosing a router for a different chat offline.
  **Send and wait** uses one confirmation for one linked reply. Only a
  verified receipt starts a receive-only wait on the same pinned router.
  A Linux TCP check with the original locked received an answer sent
  nine seconds later. The reopened original showed the question and
  answer once each. A silent router did not extend the send. Focused
  UI checks covered the one-time choice and keeping drafts separate.
  The same late answer passed on the GrapheneOS 17 emulator with
  APK `c9240ca14f73`. The phone and both desktops showed it once.
  In the Android lab client, [request background checks after sending](../clients/wobbegong-android/README.md#check-linked-inboxes-while-the-app-is-closed)
  for the same chat with one passphrase entry. A verified delivery
  and a ready inbox are required before Android can offer **Close and
  check**. Focused Linux and UI checks covered a single recipient,
  missing receipts, queued drafts and a separate foreground wait.
  GrapheneOS 17 emulator APK `f81fc1dcf598` showed the prompt after
  the contact confirmed a reply. The phone closed without a second
  foreground check, read the next text offline and reconnected without
  duplicates. Revocation held after reopening.
  An updated device also [pauses sends and retries](../clients/wobbegong-secure/README.md#resume-replies-after-a-device-list-change)
  under the old sharing approval. Linux checks verified that a delayed
  receipt leaves the next draft unsent, reviewed drafts survive renewal
  and ordinary inboxes still work. A contact that has not received the
  revocation may still deliver previously queued messages.
  The [owner review](../clients/wobbegong-secure/README.md#review-inbox-approvals-on-the-original-desktop)
  distinguishes earlier device lists from the latest recorded list.
  Linux verified overlapping approvals and expiry. The owner can prepare
  a list-only update from the review or **Manage device…**. A successful
  shared history sync can replace that manual transfer. A Linux check
  linked a tablet, then synced an unchanged chat on the phone. The phone
  saved the new signed list and the tablet gained no chats or subscriptions.
  **Review affected inboxes** lists paused chats first after sync, import
  or reopening the link. UI checks covered another affected chat, stale
  shortcuts and opening the directory without sending.
  Both [request reviews](../clients/wobbegong-secure/README.md#review-a-request-on-either-desktop)
  flag an earlier device list before the owner tries to approve sharing.
  The updated linked device refuses to resend an old sharing request.
  Linux verified a mixed review, a fresh renewal after missed setup and
  continued access to the pending confirmation after a second change.
  [Pending renewals](../clients/wobbegong-secure/README.md#use-private-renewal-codes)
  distinguish the 15-minute approval window from the confirmation deadline.
  A retry after restart keeps the same duration and sharing choice. Linux
  and UI checks rejected expired, replaced and stale sharing requests,
  kept confirmation available and required fresh consent for discard.
  On the GrapheneOS 17 emulator, APK `bb84006a538b` retried a missed
  request after both apps restarted. The phone kept the original deadline
  and duration, received confirmation and replied with the original app
  closed. Revocation held after another restart.
  Saved chats distinguish a sharing request from an established inbox.
  The original shows the sharing deadline separately, and the contact
  can [compare accepted inboxes](../clients/wobbegong-secure/README.md#review-delivery-devices)
  for the same chat. The review shows the earlier deadline for matching
  pairs and flags different routers or signed device lists. Linux checks
  excluded ordinary and expired inboxes and removed a revoked device
  from the comparison. UI checks covered each mismatch, reopening with a
  pending draft and clearing the label on renewal.
  Simulated Linux clocks verified unequal day windows in both directions
  and delivery after 24 hours with extended grants. The earlier deadline
  stopped queued copies and a late arrival was discarded. Checks also
  covered mismatched sharing consent at the same duration and switching
  sharing on and off by confirmed renewal.
  Over Ubuntu loopback TCP the phone disconnected
  before the tablet checked. With the original locked the tablet received
  three incoming texts and the outgoing reply once. Only the three
  incoming texts counted as unread.
  The [two-device emulator check](../clients/wobbegong-android/README.md#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
  passed for 15-minute sharing with GrapheneOS 17 APK `24c571726cf8`.
  APK `bb84006a538b` passed with 24 hours plus 15 minutes on the phone
  and 24 hours on linked Linux. The contact saw the earlier deadline on
  both rows. This checked consent and delivery immediately.
  The original exited. Each sender stopped before the other device
  collected its reply. After a cold app restart and a repeated check,
  the phone showed both replies as outgoing exactly once. Only the Linux
  reply carried **You · Another linked device**. The contact and
  reopened original each showed both texts once. After Linux was revoked,
  the owner prepared a [list-only update](../clients/wobbegong-android/README.md#resume-sharing-after-adding-or-removing-another-device)
  from the earlier approval. The phone opened **Review affected inboxes**,
  retained both texts once without a history copy and could still receive
  while sending was paused. After renewal without sharing, the next phone message
  appeared once on both desktops. This used ADB reverse and one Linux
  host. Physical devices and independent networks remain open.
  [Request ongoing history sync](../clients/wobbegong-secure/README.md#set-up-shared-history-in-the-app)
  during confirmation for one chat or two to four chats. The original
  desktop opens a review for the approved device with no contacts
  selected. In Chromium, the owner chose one verified chat, authorized
  sharing and set up inbox access separately. Focused Linux checks
  rejected conflicting choices and a group grant for a single request.
  History import alone gave no inbox access.
  On the GrapheneOS 17 emulator, APK `1a4518fd9aa5` requested two chats
  during linking. After restarting before approval, during catch-up
  and after sync, the phone showed only the two selected chats, each
  with its 15 expected texts in order and no duplicates. This run used
  ADB reverse and stopped at the separate inbox setup form.
  The desktop offers [encrypted updates by QR](../clients/wobbegong-android/README.md#scan-an-encrypted-update)
  for 1 KiB, 4 KiB and 16 KiB sealed copies. Larger updates still use
  paste. **Play parts automatically** cycles through four or sixteen
  codes for up to 40 seconds. Focused Rust and Java checks covered all
  frame positions, out-of-order scans, repeats and mixed copies.
  UI checks covered manual override, wraparound and closing the panel.
  GrapheneOS 17 emulator APK `1b9cf6838f4b` imported sixteen desktop
  QR images through its installed decoder. A longer message appeared
  once in the intended chat and was absent from the second chat.
  The same run passed offline replies, retry after restart, routed
  renewal and revocation over ADB reverse.
  The driver advanced the frames manually. Test hands-free paging
  and focus on a physical phone.
  A local check rendered synthetic copies from Rust through the desktop
  canvas code and recovered the same bytes with the Android decoder.
  A signed device list and a short conversation fit the QR transfer.
  Java rejected mixed parts and the UI ignored stale scans. On the
  GrapheneOS 17 emulator, APK `88274e24de25` imported two contacts
  from one QR and shared history from four. Each scan filled the field
  before passphrase entry and confirmation. The driver opened the camera
  and supplied the desktop images to the installed decoder. The same
  run checked offline replies, receive-only collection, group renewal
  and revocation using ADB reverse. Optical capture from a real screen
  remains open.
  **Reopen last chat** opens the latest saved page with one device
  passphrase, even offline. Only the linked device remembers the
  selection. Ordinary reopen keeps all messages hidden. Removing the
  local chat clears the shortcut. Linux tests covered a newer transfer
  for a different chat, page boundaries and revocation. On disposable
  Ubuntu with the router stopped, the phone service kept the other
  chat's unread reminder and rejected conflicting shortcuts. On the
  GrapheneOS 17 emulator, APK `446b679408d1` reopened the second chat
  after a forced stop and displayed its reply once. The first chat
  retained its unread text until the phone opened it separately.
  Linux clients used `479390bb4c59` over ADB reverse. The original
  desktop app was closed and the host stayed on.
  **Continue in this chat** returns to the passphrase field. Pressing
  Enter then opens the oldest unread activity in that chat. The UI check
  preserved the other chat’s count and rejected a stale shortcut after
  switching chats. In the offline reader form at 375 pixels, Chromium
  selected incoming texts, linked replies or mixed activity as appropriate.
  Resetting the reader restored the latest-page default. On GrapheneOS
  17 emulator APK `8f33b6aa9188`, 101 new texts spanned three pages.
  After the driver removed the router mapping, Enter in the WebView
  opened the middle 50. The newest 50 stayed unread until opened.
  The saved reader offers **Select next unread chat** and shows
  **Delivery unknown** for the current contact, including beside the
  reply field. A 375-pixel Chromium fixture on Ubuntu verified contact
  switching, single-page sync access, warnings and the switch from
  request retry to renewal at the deadline. Focused UI checks kept
  unread counts intact, cleared the old page and passphrase and
  rejected stale retries without sending. The directory and reader now
  count unseen linked replies separately from new incoming texts.
  The UI check covered continuing in a chat with only linked replies
  and switching to another such chat without opening it.
  On the GrapheneOS 17 emulator,
  APK `b3ff72c8b5a4` opened the first of two unread chats after renewal.
  Selecting the next cleared the page and kept its reminder until the
  user opened it. Each chat showed its own text once. Saved-page retry
  and inline delivery warnings still need a direct Android check.
  The linked inbox keeps [new text counts](../clients/wobbegong-secure/README.md#find-a-saved-conversation)
  across restarts. A group check leaves each chat's reminders in place.
  Opening a saved page clears only its incoming texts on that device.
  Focused Linux tests covered restart, duplicate delivery, another device,
  recent and full history updates and page boundaries. **Read new texts**
  opens the page containing the oldest unopened text. After restart,
  a Linux test found the first of 51 texts in a signed recent copy on
  page two and the other 50 in the live inbox on page one. A stale
  shortcut opened nothing. The UI check verified the selected chat,
  first **New** label and remaining count. GrapheneOS 17 emulator APK
  `752310bdddf5` showed both chat shortcuts after a group check. Opening
  one chat and force-stopping the app left only the other shortcut.
  **Read new texts** opened that chat and marked the expected text once.
  **Reopen and read new texts** uses one passphrase entry when only one
  chat has new texts. In the Linux phone service on disposable Ubuntu,
  with the router stopped, two unread chats stayed closed. After one
  was read separately, ordinary reopen preserved the other reminder.
  The shortcut opened the remaining text once. The 51-text check left
  50 reminders after opening the oldest new text. Focused UI checks
  covered selection, focus and clearing the passphrase. On the
  GrapheneOS 17 emulator, APK `94043194d203` reopened after a forced
  restart and marked the only unread text once in the correct chat
  with one passphrase entry. After both inboxes renewed, the shortcut
  showed two unread chats without displaying their messages. Opening
  each chat separately showed its own new text once.
  Group history and inbox checks can now [open the only unread chat
  in the selection](../clients/wobbegong-secure/README.md#find-a-saved-conversation)
  with one passphrase entry. The option resets after each check.
  Linux checks covered three chats, ambiguous choices, an unread chat
  outside the group and receive-only checks with a pending reply.
  When a group check opens a chat, **Browse saved pages** keeps its
  position. A ready inbox also offers **Reply in this chat** and
  **Wait for texts** beneath the messages. The Linux service opened
  the second chat at the oldest of 51 missed texts. The UI fixture
  kept only that chat’s messages and router in the reply form, required
  fresh consent and left another inbox’s queued reply alone. The
  GrapheneOS 17 emulator showed both actions and opened a blank reply
  draft on the selected chat’s router. In a group history check on APK
  `99c9aa174e07`, **Browse saved pages** kept the second chat on page
  two after ADB reverse disconnected the router. The next page showed
  the remaining 50 texts in order. Returning to page two left none unread.
  On the GrapheneOS 17 emulator, APK `3646a34fb0d1` checked two inboxes
  with **Receive only**. The one new text opened once in the right chat.
  Both queued replies stayed on the phone until **Check inbox**.
  The contact and reopened Linux desktop showed both replies once.
  This run used ADB reverse.
  For a single chat, **Show the summary only** collects updates without
  clearing reminders. **Read oldest activity** opens the page with the
  first unread text or unseen linked reply. A Linux vault check opened
  51 missed texts across two pages and left the chat closed on the
  next check. A group retry narrowed to one chat defaults to a summary.
  On the GrapheneOS 17 emulator, build `9cfc5c7c1614` reported both
  kinds of activity without showing texts. Reading the Linux reply
  offline left the other chat unread across restart. Checking that
  chat opened its first new text without showing the Linux reply.
  Under **After this check**, a group inbox or history check can also
  [open the oldest unseen reply from another linked device](../clients/wobbegong-secure/README.md#find-a-saved-conversation)
  when only one selected chat has any. The default is summary only.
  Linux tests covered a verified reply with the original closed,
  ambiguous selections, stale reminders and separate read permissions.
  The UI test checked the jump to the reply and the reset after each
  check. Chromium checked the choice at 320, 375 and 1024 pixels.
  On GrapheneOS 17 emulator APK `8f33b6aa9188`, the group reply option
  opened the Linux reply in the second selected chat. The first chat
  kept its unread text. The original desktop app was stopped.
  A combined option under **After this check** opens the oldest new text
  or unseen linked reply when exactly one selected chat has activity.
  Linux checks covered conflicting choices, another unread chat outside
  the selection, a failed renewal and selecting across both reminder types.
  On GrapheneOS 17 emulator APK `99c9aa174e07`, only the second chat
  had new texts. The combined option opened the oldest of 51 and
  reset to summary only. A history grant alone offered no reply action.
  **Read oldest activity in** lets the user pick one chat before a group
  check. Linux opened the chosen chat while leaving 50 texts unread in
  another. A quiet chat and a failed renewal left all chats closed. The
  UI check rejected a page for the wrong selected contact and reset the
  choice after submission. On GrapheneOS 17 emulator APK `99c9aa174e07`,
  both chats had activity. The second selection opened above a blank
  draft. After restart the first chat was still unread and reconnecting
  added no duplicates. The original desktop was off during this check.
  After a chat's first complete history sync, missed incoming texts
  also appear under **Read new texts**. A Linux check kept an initial
  307-text import quiet, then found a backdated arrival on an older
  page. A four-page sync resumed after restart. Opening the phone's
  texts left four reminders on the tablet. Edits, retries and the
  owner's desktop reply added none. The single-chat service and UI
  checks marked newly displayed texts and preserved older-page counts.
  A private import now marks new texts on its first displayed page.
  Linux checks covered a late update and a newer live arrival saved
  before importing an older snapshot. Reopening the page cleared the label.
  Reopen a link to [find a saved conversation](../clients/wobbegong-secure/README.md#find-a-saved-conversation)
  by name or account ID. At 375 pixels, Chromium distinguished two
  identical names by full ID and selected a copy without showing texts.
  Focused UI checks kept inbox and history routers separate, selected
  one chat, cleared consent and ignored a stale result. **View queued
  replies** prepared local review without retrying delivery and stopped
  working when access expired. Reopening also shows inbox access
  deadlines without a saved router. A user can prepare a renewal or
  check for confirmation before receiving any texts. Linux checks
  covered short and day-long access, missing setup, delayed receipts,
  rollback and revocation. At 375 pixels, Chromium prepared a renewal
  without a saved address and selected an inbox with no saved chat.
  The directory also prepares a new inbox request, a blank message
  for an established inbox or a shared history check without a saved
  router. The UI check verified contact selection, clearing drafts
  and consent, expiry and pending replies. A Linux service check matched
  the immediate setup deadlines to the saved short and day-long grants.
  The UI kept the prior deadline during a failed confirmation and
  replaced it on success. APK `752310bdddf5` showed both setup deadlines
  immediately. On the GrapheneOS 17 emulator, APK `8e1f0f727443` showed
  the same renewed deadline on confirmation and the queued reply reminder.
  A waiting inbox now shows the 15-minute approval deadline separately
  from the access expiry. A confirmed renewal still waiting for setup
  directs the linked user to check or ask the contact to retry setup.
  Linux and UI checks covered reopening, an empty check and a closed
  approval window. After restart, **Finish inbox setup** offers a
  receive-only review directly on the reopened link for one to four
  waiting chats per inbox pin. Linux tests kept separate inbox pins
  apart even with shared history. The UI test covered stale selections,
  deselection, partial setup, expiry and clearing the list on close.
  **Use matching history router** lets the user fill the receive-only
  setup form after reopening when each inbox key matches its history
  grant and all selected chats have the same saved address. The Linux UI
  check rejected conflicting addresses and replaced grants, required
  fresh consent and kept history sync off. On GrapheneOS 17 emulator
  APK `2e64dea97ca1`, the app stopped before the second contact
  accepted. After restart the phone selected both waiting inboxes,
  reused the matching router with fresh consent and received the first
  chat’s waiting text. The next check reported no repeat delivery.
  The original desktop app stayed closed on a running Ubuntu host.
  A renewed chat can show both **Reply pending** and **Waiting for setup**.
  A Linux test reopened two drafts, received setup without releasing
  either and then delivered each once in order. The UI offered only a
  receive-only group check when a confirmed chat retained drafts.
  On the GrapheneOS 17 emulator, APK `479390bb4c59` showed both approval
  deadlines. After missing setup and restarting, the phone checked two
  inboxes together, collected the waiting text in one and replied first
  in the other. The original app was closed and its host stayed on.
  After setup or renewal, the linked app can prepare the first check
  with the reviewed contact and router. Retained replies can be reviewed
  locally first. The UI test covered stale selections, expiry, fresh
  consent and clearing private codes. The GrapheneOS expiry check
  opened **Review renewed inbox** after confirmation. On the GrapheneOS
  17 emulator, APK `2782972c0a22` used **Review inbox after approval**
  with the original app closed. It cleared the private code, selected
  only the agreed contact and router, then delivered the phone’s reply.
  If the linked device misses the first minute, its verified contact can
  [retry setup](../clients/wobbegong-secure/README.md#retry-missed-inbox-setup)
  without sending a chat message. Linux tests reopened the vault and
  retried the same sealed packet with two seconds left on a simulated
  day-long grant. The original expiry held. The wrong peer, device or
  router and retries after a receipt or ordinary text were rejected.
  The desktop form requires separate consent.
  **Review received requests** also lists available retries for the
  selected contacts and router. **Review retry** fills in one device ID
  and requires fresh consent. Linux tests covered separate contacts,
  router selection, receipt cleanup and refusal after a newer attempt
  or a different grant. The UI test returned to the remaining requests
  without carrying over the retry or the passphrase.
  A contact can also [retry a missed renewal confirmation](../clients/wobbegong-secure/README.md#retry-a-missed-renewal-confirmation)
  after restart without another approval. Focused tests verified that
  the original sealed confirmation survived a queued text, a verified
  receipt stopped retries and private-code acceptance stayed private.
  On disposable Ubuntu, the desktop service retried both confirmation
  and setup over TCP loopback after a simulated timeout. The Linux phone
  service confirmed the original deadline and sent first with the owner
  locked. After unlock the owner saw one copy of each expected text.
  The GrapheneOS 17 emulator on APK `479390bb4c59` missed both one-minute
  windows with the phone app stopped. After the second contact retried
  setup, the phone checked both inboxes together. The first contact
  restarted and retried renewal confirmation after queuing a text.
  **Receive only** collected that text while keeping the reply on the
  phone. After **Check inbox**, the intended contact and reopened
  original each saw one copy. Revocation held after reopening. Both
  retries used ADB reverse with the original app closed.
  [Request other inboxes too](../clients/wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app)
  prepares up to four new inboxes on the same shared history router.
  In Linux TCP loopback, the original received both selected requests
  and none for a third shared chat. Focused tests covered rollback,
  restart, separate approvals, single-chat retry and reviewing the same
  group for its first check. On the GrapheneOS 17 emulator, the phone
  requested two inboxes together over ADB reverse. The owner approved
  the second request first, then the first with fresh consent. Each
  contact accepted separately. Both chats worked with the original app closed.
  After restart, **Review request retry** selects one waiting chat with
  its original duration and approval deadline. A separate private-code
  option works without a shared route. Linux checks rejected a missing
  request, changed deadline, wrong pin and late retry. The UI kept the
  group available for a receive-only check. On the GrapheneOS 17
  emulator, APK `446b679408d1` lost its router connection for the first
  request. After both apps restarted the Linux desktop saw no request.
  With ADB reverse restored, the phone retried using the locked original
  duration and both desktops approved without copying an inbox code.
  **Finish inbox setup** also lets the linked user retry two to four
  waiting requests with the same route, duration and deadlines. Linux
  checks verified that the vault reuses the signed requests, rejects
  the whole selection if one is invalid and keeps both deadlines.
  In Ubuntu TCP loopback, resending two requests left one approval
  per selected contact on the desktop and none for a third chat.
  The UI requires fresh consent and keeps receive-only checks available
  after the approval deadline. On the GrapheneOS 17 emulator, APK
  `62a827f2354e` lost its ADB reverse route for two day-long requests.
  The desktop saw neither request. After a forced app restart and fresh
  consent, the desktop listed one request per contact with the same
  approval deadline. Neither request used a private code.
  **Finish inbox setup** keeps a common receive check when chats on
  the same router have different deadlines. The UI test offered a
  retry for one chat and fresh approval for the other. It blocked
  renewal when the waiting chat became active during review.
  For a missed approval on a day-long request,
  [**Renew missed setup**](../clients/wobbegong-secure/README.md#find-a-saved-conversation)
  uses a matching shared history route or prepares a private renewal.
  With no active inbox, the contact must review the device and choose
  **Start inbox and confirm**. A Linux test advanced past the 15-minute
  deadline, restarted the contact and received the new confirmation and
  setup without copying codes. A repeated reply produced one message
  with the original vault closed. Wrong pins, stale approval deadlines
  and acceptance as an existing inbox were rejected. On the GrapheneOS
  17 emulator, APK `446b679408d1` and Linux clients from `085b9df`
  recovered a missed approval after a real 15-minute wait over ADB
  reverse. The contact had to approve starting a new inbox. With the
  original app closed, the phone received a text and replied. The
  contact saw one reply and the reopened desktop saw each text once.
  The hosts stayed on.
  **Renew missed setup for 2 inboxes** prepares fresh approvals for
  up to four waiting chats after their common approval deadline. Linux
  checks rejected a mixed selection without saving a partial renewal.
  After restarting the linked vault, confirming one chat left the other
  pending. The first chat exchanged texts with the original closed.
  The UI checked for changed contacts and required fresh consent.
  The [paired setup check](../clients/wobbegong-android/README.md#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
  passed on the GrapheneOS 17 emulator with APK and Linux apps from
  `87605a8a71ad`. After the real 15-minute deadline the phone renewed
  both requests, restarted and retried. The desktop saw one renewal
  per contact with unchanged deadlines. With the original app closed,
  the phone explicitly selected the matching history router, confirmed
  both inboxes and received one new text in each. The driver exited
  successfully. The hosts stayed on and the test used ADB reverse.
  **Set up 2 inboxes** prepares up to four eligible chats from a shared
  transfer. After reopening, the [saved conversation directory](../clients/wobbegong-secure/README.md#find-a-saved-conversation)
  can group chats from separate transfers through the same original
  desktop and router. Linux checks kept different routers separate
  without saved addresses. UI checks excluded active and closed inboxes
  and pending renewals, rejected a changed group and required fresh
  consent. Setup can fill in a saved history router for review only
  when every selected chat has the same address and key. GrapheneOS 17
  emulator APK `2a3dc95c0116` opened **Set up shared history** after
  linking, saved both history routes, then reopened the link and used
  **Set up 2 inboxes** with the saved router and fresh consent.
  After **Sync shared history**, the linked app can prepare requests
  directly from completed chats on the reviewed router. The Linux UI
  check excluded a waiting chat and an active inbox, rejected a changed
  group and required fresh consent. The phone still needs both approvals.
  GrapheneOS 17 emulator APK `2e64dea97ca1` prepared both requests
  directly after sync. Reopening still required a separate submission.
  [Renew other inboxes too](../clients/wobbegong-secure/README.md#renew-a-linked-inbox)
  requests renewal for up to four ready chats on one shared router.
  A Linux test rejected a group with an unsent reply without saving
  any drafts. Two eligible requests survived restart. Confirming the
  second left the first pending and the wrong chat rejected the proof.
  UI checks covered selection changes, saved routers, separate deadlines
  and retrying one chat with fresh consent.
  After restart, **Review retry for 2 renewals** can resend up to four
  matching signed renewals. Linux checks kept deadlines unchanged and
  rejected a selection with an already confirmed chat. The UI excluded
  queued replies and stopped a retry when a device list changed. Ubuntu
  TCP loopback showed one request per chat after resending both. Confirming
  one kept the other pending. The paired Android check above also
  verified both retries after restart.
  **Saved inboxes** can prepare a renewal for one to four ready chats.
  UI checks kept a single eligible chat available when another shortcut
  expired. The open reader kept its saved page and removed expired actions.
  Neither change opened a form or contacted the router.
  Linux checks kept inbox access after a history router change and
  excluded the mismatched key from group renewal. UI checks rejected
  stale selections and left pending replies out of the request.
  When only a history address is saved, reopening the link can offer
  renewal under **Shared history**. Linux checked that the active inbox
  key matches and kept the key out of the generic directory. The UI
  required **Use matching history router** and fresh consent, excluded
  queued replies and blocked replaced grants even after a duration change.
  **Receive only** under **Shared history** also works for established
  inboxes when only the history address is saved. A Linux check kept
  the matching key available with a queued reply while blocking renewal.
  The UI selected three matching inboxes, excluded a fourth, cleared
  prior consent and stopped a check on address change or expiry.
  Linux UI checks combined chats when only some saved the same router
  for their inbox. A different address stayed separate. Changing the
  selection cleared consent. Replacing or expiring a saved entry stopped
  the check. Two chats on the same original desktop requested renewal
  together, leaving a third chat’s draft queued. After a simulated
  restart, retry kept the approval deadline. Only the confirmed chat
  received a new access deadline.
  When the original desktop comes back online, **Use matching inbox
  router** can fill a missing address for shared history. A Linux UI
  check prepared two chats, left a draft queued and excluded a different
  history address and an unmatched key. Replacing or expiring the inbox
  entry or adding a conflicting history address stopped submission.
  A single chat requested a summary without opening unread texts.
  Saving an inbox router now reports the history key match immediately.
  Linux verified the result before and after a grant moved to another
  router. The UI offered catch-up after a receive without reopening the
  link and removed it when a later save reported a different key. Ubuntu
  loopback checked the match after renewal and its absence on an inbox
  without shared history, including a confirmed reply.
  Saving a history router also offers **Receive only** for matching
  active inboxes. The Linux UI check selected two of four chats, kept
  a draft queued and prepared a second check with fresh consent. A
  replaced inbox entry stopped submission. The vault check excluded a
  different address or key, expired access and pending renewal without
  advancing the inbox clock. On the GrapheneOS 17 emulator, APK
  `7bbad54663e1` went from receive-only to shared history and back
  without reopening the link. The phone picked up a new desktop text
  and kept a draft queued across the switch. Only the intended contact
  received the edited reply and follow-up. The reopened desktop
  showed eight expected texts once each in the correct chats and
  received two renewal requests. This used ADB reverse on one Ubuntu
  host. The separate background failure case still needs a phone run.
  GrapheneOS 17 emulator APK `fe3acf2dfab9` received one new text per
  chat with only the history router saved and the original app closed.
  The queued reply reached its intended contact once after a separate
  **Check inbox**. After restart the desktop received one renewal request
  per chat. The test used two chats over ADB reverse on one Ubuntu host.
  **Check other confirmations too** listens for up to four selected
  renewals together. In TCP loopback on disposable Ubuntu, both requests
  reached the owner. Only the second received approval. With the original
  locked, the linked service rejected a wrong router, confirmed the
  second grant and retained the first pending renewal on reopen.
  After a missed first approval, **Finish inbox setup** now offers
  confirmation checks even without a saved inbox address. The UI check
  required a separate tap to reuse a matching history router and blocked
  changed addresses, mismatched pins, replaced renewals and expired
  original grants. A pending renewal remains available for manual checks.
  After an old inbox expires, the private app can still offer the
  history router that matched when renewal was requested. Linux checks
  excluded another pin, a disallowed route and a forgotten shortcut.
  The UI required an explicit choice and fresh consent, rejected a
  replaced renewal and checked two confirmations without syncing history.
  The same shortcut can retry pending requests before approval closes.
  Linux accepted a retry one second before that deadline with the old
  grant expired. At the deadline, the UI removed retry while keeping
  confirmation checks available.
  On the GrapheneOS 17 emulator, APK `5a7c5b18d965` retried two
  pending renewals after both 15-minute inboxes expired. The desktop
  saw one request per chat with unchanged deadlines. With the original
  app closed, the phone collected both confirmations, restarted and
  received both texts. Rechecking showed each text once in its own
  chat. This used ADB reverse with the original host running.
  **Receive setup and new texts after renewal** starts a receive-only
  check for each verified grant. On disposable Ubuntu with the original
  locked, the second inbox became ready and saved its router. The first
  stayed pending with no saved router. UI checks kept new texts unread,
  preserved approval when receiving failed and required fresh consent.
  After confirmation and restart, **Finish inbox setup** can offer a
  matching history router for receive-only setup. Linux checks removed
  the shortcut when the history key changed and kept carried drafts
  queued while two inboxes finished setup.
  Linux and UI checks covered optional reading after renewal. Only a
  confirmed inbox with a successful receive can open the first unread
  page, and only if no other selected chat has unread texts. The linked
  app can retry incomplete receives separately without sending drafts.
  On the GrapheneOS 17 emulator, APK `bb84006a538b` used **Renew 2
  inboxes** and restarted after both contacts accepted. With the original
  app closed, one confirmation check received a new text in each chat.
  With optional reading selected, both reminders appeared and neither
  message opened. Reopening restored both
  router shortcuts. The phone and reopened desktop showed each text once
  in its own chat. Stopping one inbox left the other usable. Revoking
  the link locked both after restart. This used ADB reverse with the
  original host running.
  Both desktops can [review requests for up to four selected contacts](../clients/wobbegong-secure/README.md#review-a-request-on-either-desktop).
  Focused Linux and UI checks covered matching names, unselected chats,
  expiry and returning to remaining requests with fresh consent. Approval
  and acceptance still apply to one contact and one device at a time.
  On the original desktop, **Review requests by device** finds a phone’s
  recent requests across shared chats on the selected router. The owner
  can start with the device ID and choose the conversations from the
  results. Focused Linux checks found three requests, excluded a fourth
  chat, another device and a different route, and rejected a revoked ID.
  UI checks covered matching device names, changed selections and fresh
  consent when returning to the remaining requests. With Linux and the
  GrapheneOS 17 emulator both on `94043194d203`, selecting the phone
  found both setup requests over ADB reverse. The owner approved the
  second chat first, then returned to the first with fresh consent.
  Each contact accepted separately.
  The original desktop can start this review from the shared copy
  or **Manage device…**. Only the first path keeps the router. Both
  require fresh consent. UI checks rejected a changed device, owner,
  router or device list. Chromium on disposable Ubuntu matched the
  incoming request after import, rejected a different duration and
  exchanged texts after the owner and contact confirmed separately.
  The GrapheneOS 17 emulator on APK `88f9a91bdf8c` selected a contact
  for an inbox request, started a blank message from the directory and
  reopened the queue after a forced restart. The second contact's delayed
  export showed all four texts once, in order, with shared history off.
  Owners can [name an approved device](../clients/wobbegong-secure/README.md#name-an-approved-device)
  in the original encrypted vault. **Approve a device or revoke a link**
  now sits below **Lock Vault**. The optional private name and new
  approval save together. A vault check forced the name write to
  fail and confirmed the second device stayed unapproved. Retrying
  the original request could not overwrite a later rename.
  The name appears beside the full ID in both pickers. UI checks
  selected the intended ID even with two matching names.
  A vault test kept the approval proof unchanged,
  rejected paused keys and stale edits, and removed the name on revoke.
  Chromium on disposable Ubuntu cleared the name on a changed request,
  saved it at approval and kept it after a failed rename. The owner
  then renamed the device, used it for a transfer and revoked it. The linked profile
  saw the full ID without the name. Focused UI checks showed names on
  history access and only the owner’s side of received inbox requests.
  After approval, **Choose what to copy to this device** opens a
  one-time transfer for that ID. Focused UI checks excluded paused
  devices, rejected stale selections and cleared the previous request,
  contact choices, passphrase and encrypted output. Sharing still
  requires a fresh signed request and the owner's passphrase.
  For manual transfers, inbox approvals and renewals the original
  desktop can select an approved device after comparing its full ID
  with the linked screen. UI checks excluded paused devices, rejected
  stale choices and cleared old requests and consent. First enrollment
  and acceptance by a contact still require separate device ID entry.
  The app and Linux CLI can [copy contact names and IDs without texts](../clients/wobbegong-secure/README.md#copy-contacts-without-texts)
  for up to 16 verified contacts per signed update. A focused test checked
  the payload before encryption, rejected duplicate or blocked selections
  and rejected replay. Updating a name preserved existing messages after
  restart. A new contact gained no inbox, DM session or history subscription.
  In Chromium on disposable Ubuntu, both imported contacts had empty
  conversations until the owner separately shared their text history.
  The original could still withdraw just one chat. On GrapheneOS 17,
  lab APK `82422f5a8c22` imported two of three verified contacts. Neither
  chat showed texts or a sync option until separately authorized.
  The desktop can also [include names alongside selected recent chats](../clients/wobbegong-secure/README.md#copy-selected-text-history)
  in one encrypted update for up to 16 contacts total. Linux tests
  inspected the decrypted payload for excluded text, rejected overlap
  and replay, and preserved a names-only contact’s previous messages
  across restart. With matching builds, Linux terminals can use
  [`wbg device mixed-export`](../clients/wobbegong-secure/README.md#update-a-device-list-or-conversation-between-linux-terminals).
  A folder transfer reopened with incoming and outgoing texts for the
  selected chat and no texts for the other contact. On the GrapheneOS
  17 emulator, APK `479390bb4c59` opened the selected chat and saved
  the second contact without texts. A third contact was omitted.
  The original desktop can [rename a contact or restore the original name](../clients/wobbegong-secure/README.md#rename-a-contact-on-your-devices)
  without changing peer records or safety codes. In Linux loopback,
  only the selected chat received its new name, without a new text.
  Reopening retained the name. Resetting it preserved the saved messages.
  Checks rejected a stale name, a wrong account and a blocked contact.
  On the GrapheneOS 17 emulator, the existing APK `ef96ea64c1cc`
  received the new name from the updated desktop, retained it after a
  forced restart and restored the original name on the next inbox sync.
  If a manual update overlaps a signed history sync, a conflicting
  names-only entry keeps the synced name. The linked device reports
  how many names it kept and applies the other entries. A fresh request
  can update that name again without changing history or inbox access.
  The [manual refresh](../clients/wobbegong-secure/README.md#copy-selected-text-history)
  supports up to 16 selected verified contacts per update and up to 50
  recent eligible texts per contact. Linux tests refreshed two chats
  twice without duplication, retained an unselected chat, applied edits
  and deletions, and prevented a pending response from restoring a
  removed local copy. Importing a delayed copy in the app now shows
  the latest saved page, including newer texts already on that device.
  A Linux check received a text before import and another afterward.
  Both remained visible after restart, with the older texts on page two.
  A separate [full conversation catch-up](../clients/wobbegong-secure/README.md#catch-up-on-a-full-conversation)
  resumes from the last imported page. The Linux CLI recovered 307 texts
  in two encrypted transfers across seven local pages. Host tests included
  a restart, a lost response, a backdated text, edits and deletions.
  When switching from a recent copy to full history, a linked device
  keeps identifiable texts available offline across partial transfers.
  A Linux check restarted after the first of three pages, applied an
  edit once and removed an obsolete copy when the transfer finished.
  The reader warns that edits and deletions can still be pending.
  Reopening lists unfinished conversations from the last verified page.
  Four shared chats retained separate reminders across restart. A manual
  transfer kept its reminder through a lost response and cleared it after
  the final page. The UI check selected one incomplete chat without
  carrying over a draft or consent. **Read or continue** can prepare a
  private continuation without displaying saved texts. A focused UI
  check verified the contact ID on the request and cleared its code,
  QR image and passphrase on selection change. When shared history
  advances the same chat, the linked device retires the old continuation
  and clears the reminder. A Linux test rejected the obsolete copy after
  restart. An unchanged sync, a rejected page and a different chat’s sync
  preserved the applicable request. On the GrapheneOS 17 emulator,
  build `9cfc5c7c1614` reopened a pending private request after restart.
  Catching up two shared chats cleared the obsolete request and kept
  all 31 texts in order across both chats, with no duplicates.
  The same build kept a recent text readable after the first page
  of a private transfer. With the test router disconnected after
  restart, the phone opened the saved text and prepared a continuation
  for that chat. The final import showed all 11 texts once in order
  and cleared the unfinished reminder.
  [Automatic Linux updates](../clients/wobbegong-secure/README.md#sync-desktop-texts-to-linked-devices)
  require an initial encrypted transfer to each linked device. The app
  can start ongoing sharing for two to four verified chats in one
  transfer. Each chat has its own permission and sync position.
  Chromium on disposable Ubuntu imported two conversations at phone
  width. Changing the selection cleared consent and the passphrase.
  After the owner stopped one chat, only the other received new texts.
  A vault test transferred four first pages with large texts and
  checked restart, separate continuation, failed import and replay.
  On the GrapheneOS 17 emulator, the installed x86-64 app from
  `494c6e4dca05` imported two shared chats from one transfer over a
  private handoff. After restart it synced each conversation over ADB
  reverse without mixing or duplicating texts. Renewal and revocation
  passed. Repeat on a physical phone without ADB forwarding.
  After that, the linked CLI requests missed pages and the signed device list
  through the approved router while the original is unlocked. The two-hop
  in-process test covered large texts, lost replies, restart, edits,
  deletion, replay, a second device and withdrawal. A Linux loopback TCP
  test caught up after unlocking the original desktop. The Linux-hosted
  phone interface resumed that checkpoint, retrieved four large messages
  across multiple pages and applied an edit and deletion.
  [The app](../clients/wobbegong-secure/README.md#set-up-shared-history-in-the-app)
  can refresh one to four shared chats together without an inbox or
  during an inbox check. A Linux TCP test synced two selected histories,
  left a third unchanged and rejected a mismatched router. The UI
  test kept a pending reply queued and showed separate results for
  complete and partial chats. After a group history sync, the app can
  select failed chats for another attempt alongside unfinished ones.
  The UI check retried only the failed chat after fresh confirmation
  and left a queued reply untouched. A failed inbox check alone did
  not select a history route. On the GrapheneOS 17 emulator the debug
  APK from `cd8b91a119b3` refreshed both chats in one history request
  over ADB reverse. Each saved copy held the expected texts once, with
  no texts from the other conversation.
  Linked devices can [remember a shared history router](../clients/wobbegong-secure/README.md#remember-a-shared-history-router)
  independently of inbox expiry. On disposable Ubuntu the Linux TCP test
  reopened two selected history shortcuts without any inbox grants.
  Focused checks covered a replaced grant, revocation, removing a shortcut
  and reviewing a group without sending. GrapheneOS 17 emulator APK
  `dc46682e9681` reopened two selected chats after a forced restart,
  synced both over ADB reverse after fresh confirmation and forgot
  one saved history address without removing the other.
  When importing history, the linked reader keeps unrelated chats’
  router shortcuts and setup groups. It refreshes unread counts for
  the transferred chats while opening only the first saved page.
  A Linux daemon check verified that two successive imports returned
  counts for just the selected pair each time. The UI check covered
  remaining unread texts, replaced permissions and an incomplete
  response. APK `b3ff72c8b5a4` imported a pair on GrapheneOS. Retaining
  unrelated shortcuts during a second import still needs an Android check.
  **Update sharing** retries one chat without replacing its permission
  or saved router. Linux checks kept sync working after a rejected retry.
  Changing router keys required a signed continuation for that chat and
  disabled its old route. The UI check required fresh consent.
  On the original Linux desktop, [review history access](../clients/wobbegong-secure/README.md#review-history-access-on-the-original-desktop)
  lists local permissions by device for a verified chat. Choosing a
  device prepares the form and requires fresh consent. **Manage device**
  → **Review shared chats** lists that device’s history permissions
  across routers without opening messages. Linux checks separated four
  grants on a phone from a tablet with none and rejected a revoked ID.
  Both reviews show whether the original accepted a signed sync request
  for the current grant. They reuse existing replay records without
  adding activity logs. A request cannot establish receipt. Focused checks
  covered independent chats, a replacement route and an unopened response.
  In Chromium on disposable Ubuntu, the owner reviewed two chats on one
  device and withdrew one grant with fresh consent. Reopening the list
  showed only the remaining chat. A combined refresh received only that
  chat’s new text. Revoking the device then locked the linked profile.
  A fresh link now offers **Set up shared history**. In Chromium at
  375 pixels, the shortcut opened the request controls with an empty
  passphrase and disappeared once contacts arrived. The original desktop
  used **Manage device… → Review shared chats** to prepare a new share
  and confirmed two chats together. After withdrawal, only the removed
  chat was available to add again. Focused UI checks rejected stale
  selections and kept paused devices out of setup.
  If an inbox fails during a combined check, the app still reports
  verified history progress separately. Focused Linux and UI tests
  preserved pending replies and suppressed results on signed revocation.
  A history-only follow-up selects waiting and partial shared chats
  from the last check. On reopen it groups partial transfers by saved
  history router. The UI test selected two of four chats, required
  fresh consent, preserved a pending reply and rejected a changed
  router. On the GrapheneOS 17 emulator, APK `087b6b8de31b` prepared
  both waiting chats for history sync with the original closed and
  cleared consent. On the GrapheneOS 17 emulator, APK `ef96ea64c1cc`
  reopened two incomplete chats as a group after a forced restart.
  Both finished after fresh consent. After a second restart each chat
  held its 15 texts once and in order, with both reminders cleared.
  Chromium on disposable Ubuntu verified delivery with the original
  off, catch-up after reopening, duplicate suppression, withdrawal and
  local disconnection. Pages resume across seven-second foreground checks.
  **Sync shared history** offers a one-time 30-second check for larger
  transfers. Each chat still waits at most seven seconds for a page.
  The Linux phone interface received 14 full-size texts in one request
  over a disposable Ubuntu loopback router, then applied a deletion on
  the default check. A foreground inbox check can now use the same
  30-second history option with separate consent. This leaves inbox
  timing unchanged. The UI test covered two chats, keeping replies
  queued during **Receive only**, switching to background checks and
  clearing the choices. On GrapheneOS 17 emulator APK `99c9aa174e07`
  with ADB reverse, **Receive only** and **Wait for changes** picked up
  one desktop text sent after nine seconds. It appeared once, and the
  history choices cleared.
  **Wait for changes** lets a linked device recheck selected histories
  after an unchanged page or a timeout while the original desktop
  reconnects. Each chat finishes after catching up on a text change.
  The 30-second limit and separate approval for inbox access still apply.
  **Receive only** and history-only checks keep pending replies queued.
  **Check inbox** can retry them.
  GrapheneOS 17 emulator APK and Linux desktop `0e52b8b5d4e9` passed
  [shared history recovery](../clients/wobbegong-android/README.md#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
  over ADB reverse. The desktop showed one QR code at a time when
  switching between the 16-part copy and the router invitation. Both
  partial chats resumed after restart. The phone required fresh consent
  for **Wait for changes** and received a delayed text in the same sync.
  After another restart, importing a conflicting name kept the synced
  name. The two chats held 16 and 15 texts in order, each once.
  **Set up 2 inboxes** selected both contacts without sending requests.
  The installed GrapheneOS emulator app retrieved desktop changes on
  demand and during an inbox check after the original reopened.
  Android keeps each history request open over ADB reverse until the
  pinned router responds. Only an authenticated
  history page advances the saved checkpoint. Verify background behavior.
  A linked device that had received a revocation for another device
  rejected an older original vault after restart, even after the restored
  vault made different changes and advanced past the saved revision.
  A restored original can [check for a missed revocation](../clients/wobbegong-secure/README.md#check-for-a-missed-revocation)
  with a verified contact on the previously approved router. Only the
  original account’s signed withdrawal can reinstate the ban. A vault
  test restored both stores, recovered the ban after a contact restart
  and rejected history export to the old phone. A Chromium test on
  disposable Ubuntu restored the original desktop, recovered the notice
  through the contact, reopened the original and applied the same notice
  to the linked profile. No response left the approval unchanged.
  This check is manual. It needs a contact that retained the notice and
  a backup with the matching grant. A [restored original](../clients/wobbegong-secure/README.md#check-a-device-list-after-restoring-a-backup)
  pauses approvals without matching local permission, including older
  preview approvals. The desktop cannot send history, authorize new
  inboxes or accept linked chat copies for paused keys. A normal restart
  kept access. A database rollback, a Unix file copy and a missing marker
  paused it. Approving a fresh key left older entries paused. Chromium
  on disposable Ubuntu showed the pause after restore and recovered
  the signed withdrawal from the verified contact. The owner can also
  revoke directly.
  A contact can keep delivering to an existing inbox until revocation
  or expiry. A [restored contact](../clients/wobbegong-secure/README.md#restore-a-contacts-desktop)
  without matching local permission stops using saved sessions and
  queued inbox copies. An in-place rollback after withdrawal blocked
  a sealed retry. A fresh device received its own grant. Chromium on
  disposable Ubuntu confirmed delivery to the original desktop alone
  after replacing the contact database. A normal contact restart kept
  the inbox working. The optional [separate Linux permission storage](../clients/wobbegong-secure/README.md#keep-permissions-on-a-separate-linux-filesystem)
  kept revocations effective through a [complete ext4 volume restore](../crates/wbg-vault/README.md#verify-a-complete-linux-volume-restore)
  on disposable Ubuntu. The test restored the owner image first, then
  the contact image, with matching database and marker contents and inode
  numbers. The owner paused the stale approval and recovered the signed
  withdrawal from the contact. The restored contact rejected a sealed
  retry and kept the ordinary outbox entry. A newly approved device
  received the next message once despite a replay. Both roles used one
  VM and kept permissions on a third filesystem. Rolling that filesystem
  back with the corresponding vault can still undo a withdrawal.
  On single-disk Linux hosts, [optional TPM storage](../clients/wobbegong-secure/README.md#protect-linked-permissions-on-a-single-linux-disk)
  keeps the permission records outside the disk. A disposable Ubuntu
  guest used a software TPM through the Linux resource manager. Removing
  it paused the link, refused revocation and blocked a queued retry.
  After reconnecting the same TPM, the ext4 restore test passed for both
  roles, including signed withdrawal recovery and delivery to a new key
  exactly once. The test kept the TPM state current throughout both
  restores. Real hardware, unprotected hosts and snapshots that also
  roll back the TPM remain outside this result.
  Desktops without a TPM or second disk can opt into
  [permissions for one Linux boot](../clients/wobbegong-secure/README.md#limit-linked-permissions-to-one-linux-boot).
  The owner test kept the link through app restart and paused it after
  a simulated boot ID change even with the old files present. Restoring
  a contact's vault in place could not retry a revoked delivery. This
  mode requires fresh consent after reboot. On one virtual disk without
  a TPM, a KVM guest kept its approvals across a vault reopen. After
  power-off and a fresh kernel boot, the owner link paused and the
  contact could no longer send the queued copy. The ordinary message
  remained queued. After revocation and fresh approval, the contact
  could prepare a new copy for the replacement device.
  The [Linux retirement command](../clients/wobbegong-secure/README.md#retire-lost-permission-storage)
  revoked two linked keys and separately ended hosted sessions with the
  storage absent. A sealed retry failed before the contact received the
  withdrawal. Reconnecting the old directory preserved an unrelated link.
  The contact acknowledged the signed withdrawal while storage was absent.
  Fresh consent with replacement storage restored delivery. A terminal
  test rejected an incorrect passphrase and local-only reapproval.
  Retirement cannot invalidate an old snapshot paired with the lost disk.
  Verify offline delivery on independent hosts.
  The [Linux offline preview](../clients/wobbegong-secure/README.md#exchange-offline-texts-from-a-linked-device)
  exchanged texts in both directions with the original vault unavailable.
  The contact accepts an owner-approved device for 15 minutes. Each device
  uses a separate encrypted session. Reordering, retry after a failed file
  export, duplicate rejection after restart and manual revocation passed.
  The [Linux router preview](../clients/wobbegong-secure/README.md#test-linked-texts-through-one-router)
  binds each grant to a router key and uses a separate tunnel per session.
  The CLI accepted a grant with the original vault closed. In-process
  tests exercised both encrypted hops, simultaneous sends, a lost receipt,
  restart, replay and revocation. Linux loopback TCP tests delivered texts
  in both directions through a running router.
  The [saved chat option](../clients/wobbegong-secure/README.md#save-linked-texts-in-both-accounts)
  requires consent from all three profiles. The verified contact queues
  a sealed copy for the original desktop. Both signatures and the current
  approval are required. In-process tests returned texts in both directions
  after restart, preserved the regular DM ratchet and reconciled duplicate
  copies with recent and full history. Linux checks covered deletions
  before and after the first catch-up. Neither a delayed reply receipt
  nor an in-flight ordinary inbox text restored a deleted message or
  added an unread reminder after catch-up. Older 15-minute grants need
  fresh inbox approval for this protection on ordinary texts that have
  never appeared in history. The regular Linux daemon returned queued
  copies over TCP after the original desktop unlocked and cleared them
  on receipt.
  The original Linux client now queues signed revocations for verified
  contacts granted router chats. In-process tests covered a notice arriving
  before approval, a forged notice, restart, a lost receipt and cancellation
  on block. An active contact terminal checks the original every 12 seconds
  over the approved router. The encrypted two-hop test rejected forged,
  expired, replayed and misdirected checks or notices. A valid withdrawal
  stopped sending and survived restart. TCP tests stopped an active
  terminal and delivered a pending notice after unlock. A newer verified
  contact route now brings pending notices forward even when learned
  through a directory lookup. If delivery fails, the chat can continue
  until the grant expires. A revoked device can receive only its
  own signed notice through a history route active at revocation. It must
  sync that chat while the original is unlocked on the pinned router.
  The notice locks the link across restarts without erasing local copies.
  The linked installation retains an encrypted copy of the signed notice
  beside the database. Linux tests restored pending and confirmed databases
  after withdrawal. Neither reopened the link, and another approved key
  stayed usable. A damaged record blocked the stale database. A full
  rollback of both records can still expose previously saved chats offline.
  In a Linux test, a phone backup made after a successful exchange could
  still prepare a message. A restarted contact that had received the notice
  rejected it and refused to send to that key. The restored owner recovered
  the signed notice from the contact and refused the old history request.
  [Link this device again](../clients/wobbegong-secure/README.md#link-this-device-again-after-revocation)
  clears a withdrawn profile with explicit consent and the device passphrase.
  Linux checks rejected active links, pending requests, mismatched IDs and
  repeats. Fresh approval started with an empty directory. Sharing a new
  chat left the old one inaccessible. Restoring the old database still
  showed the lock. On the GrapheneOS 17 emulator, debug APK `5a7c5b18d965`
  restored a two-chat database after sync delivered the withdrawal.
  **Reopen last chat** showed the lock with the test router disconnected.
  After a fresh request and restart, the old approval failed. The Ubuntu
  desktop from `87605a8a71ad` approved the new ID and sent one chat.
  Only that chat appeared. This [restore check](../clients/wobbegong-android/README.md#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
  used ADB reverse and kept the local withdrawal intact.
  In-process checks rejected a wrong-device notice, replay, a mismatched
  route and an earlier page arriving after the lock. Chromium on disposable
  Ubuntu verified that stopping one share left the other chat usable.
  Revoking the whole link then cleared both chats from the screen on sync.
  Reopening showed the lock and allowed explicit local cleanup. The
  GrapheneOS 17 emulator locked the link on sync before receiving any
  QR code. After local cleanup, reopening still showed the lock and
  hid the cleanup form. Offline transfers and devices without a matching
  route still need the manual notice.
  The [Android preview](../clients/wobbegong-android/README.md#exchange-offline-texts-on-a-linked-phone)
  uses the same packets through the private WebView. Host tests covered
  approval, two-way texts, replay, revocation and network settings.
  A confirmed linked phone can [return to Phone only](../clients/wobbegong-android/README.md#return-to-phone-only-after-an-offline-exchange)
  after an offline exchange. The switch requires the separate passphrase
  and consent. It preserves the link and rejects strict settings,
  managed profiles and saved routers. Chromium on disposable Ubuntu ran
  the Linux-hosted Android engine with two inboxes waiting. While offline
  it exchanged text codes with a third contact through the Linux CLI,
  refused a duplicate and reproduced the same reply code on retry.
  After restarting in Phone only, both inboxes delivered once. Reply,
  renewal, history and revocation checks passed. The updated
  [installed app test](../clients/wobbegong-android/README.md#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
  repeated the exchange and return to both inboxes on the Android 17
  GrapheneOS emulator with APK `7c1c337b796a` over ADB reverse.
  The [Linux inbox preview](../clients/wobbegong-secure/README.md#receive-ordinary-texts-while-the-desktop-is-off)
  lets a verified contact send new ordinary texts from the regular client
  to separately approved devices for 15 minutes by default. All three
  profiles can explicitly select 24 hours or 24 hours + 15 minutes
  from the signed request. Setup still expires in 15 minutes. Only the
  longer choice leaves a full day after the setup deadline. The Linux
  CLI rejected mismatched choices at approval, acceptance and renewal.
  A simulated clock test exchanged texts more than 24 hours after
  acceptance, recovered a delayed reply on the original and checked
  restart, duplicate handling, expiry and clock rollback. The phone
  engine kept the longer inbox available when a short inbox expired.
  On the GrapheneOS 17 emulator, installed APK `bd827bb5bfab` renewed
  for 24 hours + 15 minutes through ADB reverse. Both the original
  desktop and the contact rejected 24 hours, restarted and accepted
  the matching duration. The phone exchanged texts immediately with the
  original app stopped. Each appeared once after reopening. Revocation
  passed. Repeat on a physical phone after a full day with the original
  computer powered off and the router on another host.
  The [four-VM Linux test](../crates/wbg-daemon/README.md#test-a-day-with-the-original-desktop-powered-off)
  passed on 2026-12-25. Both owner guests were powered off for
  86,400 seconds after the contact queued a text. The linked guest
  recovered it and received a new text. The contact acknowledged its
  reply before the original booted. Both desktops showed each expected text
  once and cleared their receipt queues. The four guests shared one
  disposable Ubuntu host. Independent physical hosts remain open.
  On the original desktop, [Review inbox approvals](../clients/wobbegong-secure/README.md#review-inbox-approvals-on-the-original-desktop)
  lists the latest recorded approval deadline per chat for one device.
  **Review my devices for this chat** compares the same permissions
  across enrolled devices for one verified contact. Focused checks
  separated chat IDs, expired the phone approval independently and
  excluded the revoked tablet.
  In Chromium on Linux, **Security → Linked devices** opened both
  **My devices** and **Their delivery devices** from a verified chat.
  Each selected the correct contact and required fresh consent. The
  owner saw an enrolled device with no approval and no accepted
  delivery devices for the contact. With the updated UI script,
  **Shared history → Set up sharing** selected the same chat and
  device while leaving the request, passphrase and consent empty.
  **My devices** now compares history sync and inbox permissions in
  one local review. Linux checks separated an accepted sync request
  from inbox access, excluded a revoked device and kept history private
  for inbox-only requests. The UI check prepared setup or withdrawal
  for one chat and device, cleared consent and rejected stale controls.
  Chromium on Ubuntu showed the pending link deadline. After approval,
  **My devices** showed no shared history or inbox approval for the new
  device. **Set up history sharing** selected that device and the same
  chat with a blank passphrase and consent unchecked.
  [Inbox requests](../clients/wobbegong-secure/README.md#review-a-request-on-either-desktop)
  opens the received request review for the verified chat. For a private
  code, **My devices → Use private inbox request** selects the chat and
  device. The UI check covered changed codes, stale selections and fresh
  consent. In Chromium on one Ubuntu guest, the owner approved a private
  request, revoked a second linked profile and sent the remaining device
  an updated list without contacts or texts. Both people renewed through
  **Inbox requests**. With the original app stopped, the linked profile
  collected confirmation, received a text and delivered a reply.
  On either original Linux desktop, [choose a saved, connected router](../clients/wobbegong-secure/README.md#choose-a-connected-router-for-device-setup)
  for inbox setup or history sharing. Chromium on one Ubuntu guest
  selected a saved loopback router and reviewed requests for the
  verified chat. Forgetting the pin or disconnecting after submission
  but before the daemon received the request stopped both reviews.
  UI checks covered private LAN choices, a changed key, fresh consent
  and manual entry. The linked profile keeps its own per-chat routes.
  Only the contact can confirm acceptance of an inbox approval.
  Focused checks distinguished phone and tablet deadlines and covered
  both day-long options, pause, expiry, revocation and fresh consent.
  Renewing one of three chats kept only its later deadline after the
  short approvals expired. In Chromium on disposable Ubuntu, the owner
  saw the approved chat and deadline before the contact accepted. The
  review returned no router, message or grant code.
  On the sender’s desktop, [Review delivery devices](../clients/wobbegong-secure/README.md#review-delivery-devices)
  lists a verified contact’s accepted linked devices across routers,
  their access deadlines and outstanding text counts. The local review
  needs the desktop passphrase. Linux checks distinguished a phone with
  no outstanding texts from a tablet with three pending copies, excluded
  other chats and expired grants, and kept a revoked device out after
  database rollback. The UI test checked fresh consent, device IDs and
  clearing the list when the selected chat changed.
  The review separates prepared copies from those still waiting to
  be sealed. A Linux test counted two prepared and one waiting, then
  handled the second receipt first. Preparing a copy invalidated a
  previous stop review. Retrying the same packet kept the review valid.
  The UI check covered separate phone and tablet counts and rejected
  an inconsistent total.
  A sender can [stop one linked inbox](../clients/wobbegong-secure/README.md#stop-one-linked-inbox)
  after reviewing its device ID, deadline and queue. The sender’s desktop
  drops that inbox’s queued copies and stops accepting replies through it.
  A changed grant or queue requires a new review. Focused checks rejected
  a replaced text at the same queue depth, a different device and retry
  after restoring an older database. In Chromium on disposable Ubuntu,
  reviewing a waiting text preserved delivery. After the sender stopped
  that inbox and restarted, the linked profile received only the other
  contact’s new text. The reopened original received the first contact’s
  regular DM once. The owner’s device list and shared history stay separate.
  The sender can privately share an encrypted stop notice. **Apply stop
  notice** checks the contact signature and the owner’s approval for this
  device’s exact request. Focused Linux checks covered closing before
  setup arrived, rejecting a damaged notice, replay and the wrong device,
  preserving unsent drafts, and showing the original deadline after
  reopening a saved conversation. The notice requires manual transfer.
  In the same `94043194d203` Linux and GrapheneOS 17 emulator run,
  the first chat rejected the second contact’s notice. After applying
  it to the second chat and restarting, both saved histories remained
  readable. Only the first chat still offered replies. Revoking the
  device then locked both chats, including after reopening.
  Each verified text receipt advances only that device’s queue without
  waiting for retries to the original. In a two-device test the phone
  recovered three texts in order after receipt loss and restart while
  the tablet still awaited its first receipt. Duplicate packets added
  no texts. The test also covered deletion, revocation and expiry.
  When a delivery batch fills with work for disconnected routers, the
  sender checks for queued copies on approved live routers before
  applying the 64-item limit again. A Linux queue fixture found a text,
  a setup signal and a renewal confirmation behind 64 offline queues.
  The original queues retained their order. A separate day-grant test
  kept both texts on their approved router and replayed the same
  receipts after restart without adding duplicate texts.
  Two independently approved Linux profiles sent replies at the same
  timestamp with the original closed. The contact and original rejected
  duplicate deliveries. With only one signed copy back on the original,
  the other linked profile merged that reply with its own. After both
  arrived, recent refresh and full catch-up showed both replies once,
  in the same order on the linked profiles, including after restart.
  Live sends and released drafts now preserve milliseconds within the
  grant second. With the original closed, one Linux profile sent at
  125 ms and another released a queued draft at 999 ms of the same
  second. The contact received the later reply first. Both desktops
  and both reopened linked copies showed the earlier reply first,
  once each. For exact millisecond ties, the desktop now sorts loaded
  DMs by the first eight bytes of the linked history ordering key.
  A Linux check covered simultaneous replies, retries and both desktop
  views. A UI check merged live and paged results. Older daemons and
  matching prefixes fall back to message ID order, which can differ
  from linked history. Paging cursors still use the original message
  IDs. Grant deadlines still use whole seconds.
  The original desktop labels a verified outgoing copy **Sent from a
  linked device**. It checks the local record of accepted copies. The
  label carries no device ID or device name. Chromium on disposable
  Ubuntu showed the label on the original desktop after reopening
  and kept it off the contact’s copy and incoming messages.
  When the original desktop’s verified route recovers, the contact’s
  app retries that account’s queued copies without waiting for the
  usual timer. This applies to direct route updates and directory
  lookups. It also retries on the first live tunnel after restart.
  Each copy still requires its approved router. In a Linux loopback
  check with both retries deferred for two minutes, the restarted
  contact delivered both texts once and received both receipts.
  On Linux loopback the linked client received three queued texts and
  replied with the original locked. After unlock the original showed
  each once and cleared the regular DM receipts.
  A linked device can [send the first text](../clients/wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app)
  without waiting for a text from the contact. For up to a minute after
  acceptance, the contact’s regular client retries a sealed setup packet
  on the approved router. A receipt or the first regular text stops setup.
  A missed packet does not hold up ordinary delivery. Tests covered
  a lost setup receipt, restart, another device, a delayed packet and
  timeout. With the original app closed, Chromium on disposable Ubuntu
  sent from an empty linked chat. Both the contact and the reopened
  original showed the text once. The Linux-hosted phone engine also
  reported zero incoming texts at setup and sent first over TCP with
  the original locked. On the GrapheneOS 17 emulator, the installed
  [debug APK](../clients/wobbegong-android/README.md#previous-test-build-results)
  from `ddef5b6e7f81` checked an empty inbox and sent first over ADB
  reverse with the original app closed. Only the selected contact
  received the text. The reopened desktop showed it once in that chat.
  After checking a single ready inbox, **Reply in this chat** keeps the
  recent texts above the composer. At 375 pixels wide, Chromium on
  disposable Ubuntu showed the incoming text while typing and sent the
  reply with fresh consent and the original app closed. Both desktops
  later showed the reply once. UI checks cleared the draft and texts
  on a contact change. GrapheneOS 17 emulator APK `087b6b8de31b`
  kept the selected chat visible while composing with the router down.
  A new reply finishes as soon as the linked vault verifies the
  contact’s receipt. On Linux loopback the phone engine returned a
  confirmed send before the seven-second deadline with the owner
  locked. After an offline retry, a regular check kept listening for
  the full window. GrapheneOS emulator sends and retries passed with
  `a812a3782ab1`. The timing check ran only on Linux.
  The linked vault now saves an approved reply before connecting.
  **Queue for next check** saves the first reply in the encrypted vault
  without connecting. It stays editable and removable until a confirmed
  check connects and seals it. A focused Linux test reopened the edited
  queue, rejected stale changes and delivered the corrected text once.
  Expiry before release left no **Delivery unknown** warning. The UI
  check covered fresh consent and clearing the last queued reply.
  On the GrapheneOS 17 emulator, APK `752310bdddf5` queued the first reply
  with the contact offline. After a forced restart it edited the first
  and last texts and removed the middle one. The phone, contact and
  reopened original showed each corrected reply once. Neither desktop
  received the removed text or either draft. This used ADB reverse with
  the original app closed and its host running.
  In a Linux loopback test a silent router left the reply pending.
  A wrong router key and a second submission were refused. After a
  daemon restart, **Check inbox** delivered the saved reply once with
  the original locked. **Review retry** keeps the contact and router
  selected and requires fresh consent. In the same GrapheneOS run,
  removing the ADB router mapping left the reply queued. After a forced
  restart and confirmation, the phone, contact and reopened desktop
  showed one copy in the correct chat. The other chat stayed separate.
  **Queue another reply** lets a linked device save up to eight replies
  per contact in the encrypted vault. A check advances one reply per
  verified receipt. On Linux the phone engine queued two replies,
  restarted and delivered both in order with the original locked. The
  reopened original showed each once. Focused checks rejected stale
  submissions and expired retries.
  **Receive only** acknowledges incoming texts without sending drafts
  or retrying earlier replies. A delayed receipt can confirm a previous
  send while leaving the next draft editable. This also applies when
  the phone processes saved receipts after reopening. On Ubuntu over
  TCP with the original locked, **Wait for texts** received a text sent
  nine seconds into a receive-only check without releasing a draft. The
  optional wait lasts up to 30 seconds. A transient connection failure
  now retries on the same router within that window, including during
  the receive phase of **Send and wait**. On Ubuntu the linked phone
  engine rejected a different key, then recovered from an interrupted
  handshake on the approved route. The late text arrived once and the
  draft stayed queued. The UI check covered a disconnected wait with
  and without incoming texts. GrapheneOS 17 emulator APK `8f33b6aa9188`
  started a receive-only wait with the ADB reverse router disconnected.
  Restoring the mapping two seconds into the wait let both inboxes
  recover. UI checks also covered saved router selection, fresh consent
  and clearing the choice after a group check.
  After restart the linked app held a retry and its
  follow-up until **Check inbox** delivered both once, in order.
  With replies pending, **Receive only** is available from a saved
  group, a contact search or an open chat. A focused UI check verified
  contact selection, expiry and fresh consent before connecting.
  On the GrapheneOS 17 emulator, APK `f90a14fdbfa8` reopened a saved
  inbox after a forced restart. **Receive only** collected a new text.
  Neither queued reply appeared on the contact’s desktop until the
  phone confirmed **Check inbox**. Both replies and the incoming text
  appeared once on the phone, contact and reopened original.
  **View queued replies** reads the selected queue without sending.
  If only a history address is saved, the UI requires a separate tap
  to reuse it for one matching inbox. The UI check rejected a replaced
  reminder and expired access. A device list change still allowed local
  review and editing while sending stayed paused.
  The UI also kept the matching history address available for local
  review and **Receive only** after queuing or editing a draft and
  after receiving on a renewed inbox with a carried draft. A mismatched
  deadline removed the shortcut. Each use required a fresh selection.
  **View queued replies** is now available directly after saving a
  draft or follow-up. A UI check retained the contact and router,
  cleared the passphrase and consent, and rejected a replaced queue
  reminder. Opening the form made no request.
  From **View queued replies**, **Review send** and **Review retry**
  keep the replies visible through confirmation. The UI check covered
  cancellation, router changes, expired access and replaced reminders.
  With the original desktop locked, the Linux loopback test rejected
  reviews made before an edit or removal, delivered the two remaining
  replies in order and rejected reuse of the review.
  Ubuntu loopback checks stopped the router after the contact stored
  a single reply or the second of three queued replies. The linked device
  kept the unconfirmed reply pending in both cases. Retrying produced
  no duplicate. **Receive only** accepted the receipt and left the third
  draft unsent. The UI showed the confirmed and pending counts and
  offered local review and a receive-only recheck.
  On the GrapheneOS 17 emulator, APK `3976e4eac5a8` edited a draft,
  cancelled with **Keep queued**, added a follow-up and opened the
  queue directly while disconnected. With the original and contact apps
  closed, the router stopped during the reviewed send. When the router
  and contact restarted, the contact recovered only the first reply
  from the mailbox. **Receive only** collected its receipt and left the
  second draft unsent. **Review send** showed only that draft. After
  approval, the contact and reopened desktop showed both replies once
  in order. The desktop recovered eight texts across two chats and two
  renewal requests. This used ADB reverse on one Ubuntu host. A drop
  after the first receipt still needs an Android run.
  After a restart, the Linux phone
  engine removed the middle of three replies with fresh consent. Only
  the first and last reached the original. A stale selection and an
  attempt to remove the reply awaiting a receipt both failed. On the
  GrapheneOS 17 emulator, APK `ef96ea64c1cc` repeated the three-reply
  test with the original app closed. After removal and retry, both
  desktops and the restarted phone showed each remaining reply once.
  **Edit reply** updates an unsent follow-up without connecting or
  changing its position. A Linux phone engine test edited the last of
  three replies, restarted, rejected a stale edit and removed the middle
  reply. On retry the original received the corrected text once and
  never saw the draft. A focused 375-pixel Chromium check verified both
  previews and cancellation. On the GrapheneOS 17 emulator, APK
  `fa57ac733263` edited the last reply and removed the middle one
  after restart. The contact and reopened original each showed the
  corrected text once and neither showed the draft or the removed reply.
  Reopening the link flags [unconfirmed replies](../clients/wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app).
  **Pending replies** distinguishes unsent drafts that expire with
  access from the one reply that may already have reached the contact.
  The private directory returns the contact ID, deadline, queue size and
  whether the first reply is unsent. It omits message text and queue
  revisions. Linux checks covered restart, mixed queues and renewal.
  The open queue, removal preview and unsaved edits clear at the access
  deadline. A focused UI check covered a delayed timer and switching
  chats without losing the new draft. GrapheneOS 17 emulator APK
  `3646a34fb0d1` distinguished two drafts and one reply awaiting a
  receipt after restart without showing any reply text in the reminder.
  In the same run, the open draft, preview, passphrase, consent and
  retry controls cleared at the real 15-minute deadline. After a
  forced restart, the unconfirmed reply still showed a warning.
  Revoking the device locked the link across another restart.
  Chromium on disposable Ubuntu restarted the contact
  and linked client with the original closed. Selecting a reminder
  made no inbox request. Confirming once retried the saved packet,
  cleared the reminder and left one copy on each profile. Vault tests
  covered receipt loss, expiry, clock rollback and a second device.
  If the contact’s receipt is lost while inbox access is active,
  **View queued replies** can offer **Stop retry** after a matching
  outgoing copy arrives from the original desktop. The sender reviews
  it and confirms locally. The saved text stays visible and the next
  draft stays unsent. A Linux check covered recent and full history,
  restart, stale review, identical texts and a late receipt. The action
  does not mark the reply delivered.
  After expiry, **Delivery unknown** shows the number of unconfirmed
  replies per contact and the latest unresolved deadline. On Linux, two
  lost receipts stayed visible after a third send succeeded and the vault
  reopened. Signed history cleared the two warnings independently in
  reverse order. The linked UI can prepare a history check for up to
  four affected chats on one saved router. The UI check excluded an
  unaffected chat, separated routers and rejected a stale selection
  without sending. In the same GrapheneOS expiry run, each of two
  chats showed one unconfirmed reply. Group review excluded the third
  chat. Both warnings survived a sync without matching receipts and
  the third chat’s renewal. Multiple expired replies within a single
  chat still need Android verification.
  A tablet test lost the receipt
  after the contact saved the text. Restart and clock rollback could not
  retry the packet. Only matching signed history cleared the warning
  during sync. The UI test opened history review without sending or
  reusing consent. On the GrapheneOS 17 emulator, APK `dc46682e9681`
  stayed stopped through a real 15-minute expiry. On reopening, only
  the affected contact appeared, with no reply text or retry. Syncing
  unrelated history kept the warning. A signed revocation cleared the
  shortcuts and locked the link. This run used ADB reverse.
  On the GrapheneOS 17 emulator, the [installed debug APK](../clients/wobbegong-android/README.md#previous-test-build-results)
  from `cf5caca101fb` recovered the reminder in a new process after a
  forced stop. The retry required fresh consent. After a second forced
  stop the reminder stayed gone and the phone showed one saved reply
  before the original app reopened. The contact and reopened desktop
  each showed one copy. This test used ADB reverse.
  The [linked Android inbox](../clients/wobbegong-android/README.md#check-a-linked-inbox-with-the-desktop-off)
  uses the same session for a seven-second foreground check or reply.
  Host tests covered approval, loopback pinning, offline restrictions,
  pending replies and clearing the WebView form. Chromium at 375 pixels
  reopened a link through the Linux-hosted Android engine, passed a
  request to the Linux CLI for approval and checked the inbox through
  a live router with the original vault closed. All six
  `linked_tunnel_loopback_tcp` tests passed on disposable Ubuntu,
  including phone engine and Linux terminal replies with the original
  locked, followed by exactly one copy of each text after unlock.
  The [Linux desktop controls](../clients/wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app)
  use the private launcher session. A three-profile Chromium test on
  disposable Ubuntu linked a fresh profile, approved its inbox and
  stopped the original app. The verified contact accepted the inbox
  and sent a regular text. The linked profile received it and replied.
  Reopening the original showed each text once. Chromium also exercised
  the 24-hour choice with a pending reply and a contact restart. The
  deadline was tested with a simulated clock.
  The [saved contact picker](../clients/wobbegong-secure/README.md#check-several-linked-inboxes-together)
  lists local copies and unexpired inbox requests after reopening the
  link. Local page controls work without a full-history grant. A Linux
  test reopened a recent copy plus one live arrival and read all 51
  texts across two pages. The UI test kept manual catch-up hidden.
  A single inbox result can open **Browse saved pages** without
  fetching page one again. The Linux phone engine exposed only the
  latest 50 of 51 texts and an older-page flag. The UI check showed
  the arrival count, rejected a different contact and required fresh
  credentials to continue. On GrapheneOS 17 emulator build `2026122100`,
  APK `ef96ea64c1cc` opened the older page from a shared history
  result and returned to all 50 newer texts in order.
  A single check can include up to four inboxes on one pinned
  router. If only some checks finish, **Recheck 2 inboxes · Receive
  only** selects failed checks, unfinished setup and interrupted waits.
  A text saved before a disconnect still appears in the arrival count.
  The Linux UI check excluded completed inboxes, rejected a changed
  router, expired access and a pending renewal, and kept replies queued.
  After **Send and wait** confirmed delivery and lost the connection,
  the shortcut prepared only a receive. Rechecking one inbox required
  fresh consent and defaulted to a summary. On GrapheneOS 17 emulator
  APK `8f33b6aa9188`, both checks failed without the router. The
  shortcut kept the two IDs and router, cleared consent and prepared
  a receive-only check. On GrapheneOS 17 emulator APK `2e64dea97ca1`
  with matching Linux apps, stopping the test router after a confirmed
  send preserved the receipt. A second outage left one of two checks
  incomplete. The first kept its new text and linked reply. The phone
  selected only the interrupted inbox, required fresh consent and
  received its new text after the same router restarted. Both chats
  stayed closed through the summary checks.
  Chromium on disposable Ubuntu received texts from two verified
  contacts with the original app stopped. At 375 pixels wide, the picker
  and summary fit the screen. The summary exposed no message bodies.
  Each saved conversation showed only its own text, once. Closing the
  link cleared the list. Reopening restored it without opening a message.
  A ready result now offers **Write a message** for that contact alone.
  A focused UI check selected the second contact, discarded stale
  credentials and sent only after fresh consent. The [GrapheneOS 17
  foreground run](../clients/wobbegong-android/README.md#previous-test-build-results)
  from `a812a3782ab1` delivered the text only to the selected contact
  with the original app closed.
  The installed GrapheneOS emulator app (`0700cae5bbd5`) reopened both
  saved inboxes after backgrounding. With the original app stopped,
  it received both contacts’ texts in one foreground check over ADB
  reverse. Changing selection cleared consent. The summary hid message
  bodies. A reply reached only the selected contact. A queued reply to
  the other contact arrived after restart. Reopening the original showed
  each exchange once in the correct chat.
  [Saved conversations](../clients/wobbegong-secure/README.md#use-the-inbox-from-a-saved-conversation)
  now offer inbox setup, checks, replies and renewal for the displayed
  contact. Choosing an action clears the previous draft, router and
  consent. A reply keeps the selected saved page above the new draft.
  A focused UI check covered page two and clearing it on contact change.
  Chromium on disposable Ubuntu discarded another contact’s draft,
  showed only the selected chat while typing and delivered one reply
  to that contact with the original app closed. The GrapheneOS 17
  emulator kept the first saved page visible through router entry and
  typing, then recovered the queued reply after a forced restart.
  APK `446b679408d1` also displayed the older page and returned to
  all 50 newer texts in order. Composing while the older page stays
  visible still needs an installed Android check.
  A pending reply offered a retry after restart.
  Selecting the retry made no inbox request before confirmation.
  On the GrapheneOS 17 emulator, the debug app from `f53ed90f1570`
  opened setup and reply from the saved chat. After a forced restart,
  the same chat offered a retry. The phone, contact and reopened
  original each showed the reply once. Renewal and revocation passed
  over ADB reverse. Physical delivery without forwarding remains open.
  Both Linux desktops can [review received requests](../clients/wobbegong-secure/README.md#review-a-request-on-either-desktop)
  for a verified contact and pinned router. Chromium on disposable
  Ubuntu completed setup and renewal without retyping the device ID.
  Changing contacts cleared the results. Approval and acceptance still
  need independent ID checks, consent and a matching duration. Focused
  vault and UI tests checked that the selected setup deadline travels
  with confirmation and a mismatch prevents approval or acceptance.
  A linked device can [remember a router for selected inboxes](../clients/wobbegong-secure/README.md#remember-a-router-for-selected-inboxes)
  after a confirmed check or reply. With the original locked, a Linux
  phone service saved the address on verified delivery. A silent
  address with the same key left the next reply queued and the first
  address intact after restart. UI checks kept saving optional and
  cleared the choice for queued drafts. GrapheneOS 17 lab APK
  `ef7b56e638d2` saved the router on **Send and wait**, then reused
  it from the offline reader after a background check with saving
  turned off. Each contact keeps a separate expiry. Reuse
  requires the same current address and key for every selected inbox
  and fresh consent. Reopening the link offers local review of up to
  four inboxes per group, flags pending replies and shows the earliest
  expiry. Review clears any draft, passphrase and consent. It does not
  connect or retry. Focused tests covered expiry, mismatched pins,
  grouping five inboxes, pending renewals and removal during a pending
  reply. Chromium on disposable Ubuntu saved both inboxes in one check
  with the original closed. After reopening at phone width, one review
  button selected both contacts and their router. Fresh consent completed
  both checks. A Linux loopback test checked delivery and verified that
  only private resume returned the saved router. On the GrapheneOS
  emulator (`82422f5a8c22`), a forced restart offered the router only for
  its contact. After saving both inboxes, offline recall required fresh
  consent and changing the selection cleared the address. A retry with
  fresh consent delivered the pending reply.
  On the same emulator, APK `dc46682e9681` reopened a pending inbox
  group with the pinned router prefilled. Reviewing the group cleared
  the draft and passphrase. The contact received the reply after
  confirmation and the next restart showed one copy.
  Removing the router left the saved chat readable. Renewal and
  revocation passed. Physical phone verification remains open.
  [Inbox renewal](../clients/wobbegong-secure/README.md#renew-a-linked-inbox)
  stages new keys while the old inbox drains. A Chromium test renewed a
  15-minute inbox for a day, recovered a lost confirmation and exchanged
  texts with the original closed. Focused tests covered stalled setup,
  restart, outstanding replies, queued texts, stale codes and revocation.
  **Renew and keep unsent replies** preserves a reviewed queue on the
  linked device when confirmation arrives before the old deadline.
  Focused Linux and UI checks covered stale reviews, restart, expiry,
  receipt handling and delivery in order without duplicates. On the
  GrapheneOS 17 emulator, APK `8e1f0f727443` kept a reply editable through
  restart and renewal. After the next check, the intended contact and
  reopened desktop each showed one copy. The other chat showed none.
  Revocation held after reopening the linked app.
  A linked device can send its signed request over the same chat’s
  shared history route. The original verifies the request and waits
  for explicit approval. Removing sharing clears the staged request. Chromium
  on disposable Ubuntu rejected the wrong duration, restarted the
  original desktop and approved the matching request without pasting
  a request code. A second run without sharing finished using the
  fallback code after the routing attempt failed.
  The [installed GrapheneOS emulator app](../clients/wobbegong-android/README.md#previous-test-build-results)
  retried a missed request after a forced restart without extending
  the deadline. The desktop rejected the wrong duration and kept the
  request across restart. The phone sent the request and received
  confirmation over the pinned router without ADB TCP forwarding.
  That run used a private code for the owner’s approval and kept the
  Ubuntu host running.
  The original desktop can now send the signed approval directly to
  the verified contact over the pinned router. The contact must accept
  it for the same active inbox, device and duration. Chromium on
  disposable Ubuntu completed all three renewal steps without copying
  codes. Both desktops rejected a mismatched duration and restarted
  before confirming. The linked app collected the queued text once and
  replied with the original app closed. Focused tests covered duplicate
  delivery, expiry, clock rollback, a changed pin and revocation.
  GrapheneOS 17 emulator build `2026122100` also completed the full
  renewal without copying codes. The phone retried after a missed
  request and recovered confirmation after a forced restart. The
  owner and contact each confirmed separately. The original app
  reopened with one copy of each exchange. Revocation held after
  reopening the link.
  For a chat with [shared history already enabled](../clients/wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app),
  the linked device can also request its first inbox through the same
  router. Chromium on disposable Ubuntu completed setup and renewal
  without copying inbox codes. The original and contact each refused
  the wrong duration before accepting. The linked profile exchanged
  texts with the original closed. Focused tests checked expiry,
  revocation, replay and refusal to replace an active inbox. Device
  linking and the first history transfer still need a private handoff.
  The [installed GrapheneOS 17 emulator test](../clients/wobbegong-android/README.md#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
  passed with the x86-64 APK from `6fb81a4b1eba` over ADB reverse.
  One contact used the shared route for initial setup and renewal.
  A second used private codes. The phone recovered a pending reply
  after restart, the reopened desktop showed each exchange once and
  revocation held. This checked the longer duration immediately.
  Repeat on a physical phone without ADB forwarding.
  Reopening the linked profile now lists pending renewals separately
  from inboxes available for delivery. An expired inbox stayed closed
  while its accepted day renewal could still finish. The private directory
  returns the contact and expiry. New requests also include the approval
  deadline, duration and whether sharing needs a new device list.
  After restart, **Review 2 confirmations** can prepare up to four
  pending renewals on the same saved inbox address and key. The UI
  check excluded history-only addresses, mixed routers, expired
  shortcuts and changed requests. Review kept queued replies on
  the device and required fresh consent.
  On the GrapheneOS 17 emulator, APK `b3ff72c8b5a4` recovered both
  pending confirmations after a forced stop. Removing one selection
  cleared the router and consent. After fresh review, the phone
  collected both confirmations and new texts in one check. Stopping
  delivery for one chat preserved the other. Revocation locked the link.
  The run used Linux `085b9df` and ADB reverse with the original app
  closed during delivery. Its host stayed on.
  Revocation removed access to the reminders. Chromium on disposable
  Ubuntu restarted the linked app during renewal. At 375 pixels wide,
  the user could select the pending contact, re-enter the router,
  confirmation and passphrase, and consent again. The renewed inbox
  received a text and delivered a reply with the original app closed.
  A contact can now send the signed confirmation through the approved
  router for up to one minute or return a private code. On disposable
  Ubuntu, Chromium restarted the linked app, confirmed through the router
  with the original app closed, collected a text queued before confirmation
  exactly once and delivered a reply. Focused checks rejected the wrong
  router, a damaged confirmation, replay and a revoked link.
  The installed GrapheneOS emulator app also recovered a lost code.
  With [routed renewal](../clients/wobbegong-android/README.md#test-a-linked-inbox-on-a-disposable-x86-64-emulator),
  an early check timed out and kept the request pending. The app stayed
  stopped through approval, acceptance and text queuing. A new process
  cleared another chat’s draft and consent, received the confirmation
  over the router and exchanged texts with the original app closed.
  The reopened desktop showed each message once. Revocation held after
  the phone reopened. This passed with ADB reverse and over the private
  network with no ADB TCP mappings. ADB still controlled the emulator.
  On the Android 17 GrapheneOS emulator, APK `2996905562fa` used ADB
  reverse to reach a pinned router on Ubuntu. With the original app
  closed, the linked phone received a regular text, queued a reply
  while the contact was offline and retried after the contact restarted.
  All three profiles showed each text once. The phone renewed from
  15 minutes to 24 hours, recovered a lost confirmation and exchanged
  another text and reply with the original closed. Reopening the original
  showed both exchanges once.
  The [direct emulator test](../clients/wobbegong-android/README.md#test-a-direct-connection-between-disposable-guests)
  repeated the two-contact workflow between GrapheneOS and Ubuntu.
  The lab APK rejected a mismatched router key. Inboxes, history,
  retry, renewal and revocation passed without ADB TCP forwarding.
  ADB still controlled the test. The original app stopped while its
  host stayed on. On stock Android 15 and GrapheneOS 17, the linked phone saved a
  new text with the UI closed, read it offline and reconnected without
  a duplicate on either device. Verify a full day with the original host
  powered off and background delivery on a physical phone without ADB.
  Preserve existing conversations and safety codes.
  Deliver to each authorized destination. Show each message once across retries, concurrent
  sends and offline catch-up. Check that a revoked device cannot
  receive new messages or rejoin from an old backup.
- [ ] MOB-03 Separate the UI, engine and notifications. Maintain authorized background calls and messages while the UI sleeps without requiring Google services.
  The [linked inbox trial](../clients/wobbegong-android/README.md#check-linked-inboxes-while-the-app-is-closed)
  can request sealed copies for one to four approved contacts on the
  emulator’s pinned router. **Receive only** can schedule copies while
  leaving replies queued. A Linux check verified that an incoming copy
  leaves a held reply editable at its original revision. GrapheneOS 17
  emulator APK `3f9bc0afc103` scheduled two inboxes with a draft held.
  Both chats opened offline after the generic alert. The phone removed
  the draft offline. Neither desktop saw it and reconnecting added no
  duplicates. Revocation held after reopening.
  **Keep checking while the app is closed** lets the phone check a
  group now and schedule only selected chats. The Linux UI check
  excluded the first of two chats and updated the count and deadline.
  Rust checked that the foreground group stayed intact and rejected
  empty, duplicate or unrelated background selections. GrapheneOS 17
  emulator APK `e92e9e4957d1` checked both chats and scheduled only the
  second. With both radios off, only that chat had new mail. The first
  caught up on reconnection. The phone and reopened desktop showed
  both texts once in the right chats. Revocation passed. The private
  router ran on the desktop host while the original app was closed.
  A later Linux check covered a connection failure in a chat left out
  of the schedule. After all grants pass the router check, that failure
  leaves the selected chats eligible for Android approval. A failed
  selected check blocks the whole offer. The UI test confirmed that
  retry selected only the failed chat and required fresh consent to
  receive. This case still needs a phone run.
  During a scheduled check, losing the final response after router
  verification leaves the other selected inboxes eligible for the
  current run. Every connection still requires the original approved
  Wi-Fi, battery and access checks. The JVM fixture covered response
  loss before and after activity in another inbox, an incomplete frame,
  cancellation and invalid data. Partial results preserve alerts and
  prevent another scheduled run. Device verification remains open.
  The native job keeps the keys in memory, requires the same unmetered
  Wi-Fi and stops at the earliest expiry among the scheduled inboxes.
  The phone warns when the first check may miss a short approval.
  The alert and cleanup timers use the time left after consent. JVM
  checks covered time spent in the prompt, different clock advances,
  cancellation and the earliest expiry across two inboxes.
  On Android 12 or later, only the first user-requested linked check
  asks for expedited scheduling. A regular job handles a declined
  request and subsequent checks. JVM tests covered low battery and
  the 20-second delay measured from the confirmation tap.
  On the GrapheneOS 17 emulator, [APK `ef7b56e638d2`](../clients/wobbegong-android/README.md#previous-test-build-results)
  requested the first job after a receive-only check and after a
  verified reply in separate runs. Android started both jobs automatically.
  In each run the driver observed the generic alert 19 seconds after
  detaching. The phone opened the sealed text offline and reconnected
  without duplicates. Revocation held after the phone reopened.
  Linux tests verified that an empty or overlapping response keeps
  previously saved linked mail available offline. The first copy sets
  the eight-hour limit, and both storage limits preserve earlier mail.
  The phone matches callbacks to each scheduled check. A JVM test
  simulated three checks, rejected stale callback identifiers and
  enforced the 30-minute delay from completion of the prior check.
  On a fresh launch, tapping a linked alert can select the empty
  device passphrase form. The Android UI fixture checked that this
  sends no request and leaves an existing vault or a signup in progress
  alone. On GrapheneOS 17 emulator APK `be9c22a80bab`, the host
  tapped the generic notification with Wi-Fi off and the phone
  opened the blank form. **Read saved activity** showed the linked
  Linux reply after one unlock and cleared its reminder. Reconnection
  and app restart passed. After removal of the Linux device and a
  device list update, sharing paused and the phone renewed its inbox.
  Regular repeat jobs now request a 30 to 45 minute window from the
  previous completion. The JVM check verified that low battery and
  expired grants still prevent a check at the deadline. Linux reproduced
  the sender waiting for a first receipt while the locked phone could
  only copy sealed packets.
  New day requests support two outstanding ordinary texts per inbox.
  A Linux router test copied the first text, copied both on the next
  check, stopped the router and opened both once in order. Another
  test reversed delivery, lost both receipts, restarted the vault and
  recovered both receipts without advancing a third text early.
  Existing grants and short previews retain single-text delivery.
  The [repeat delivery check](../clients/wobbegong-android/README.md#previous-test-build-results)
  passed on the GrapheneOS 17 emulator with APK `be9c22a80bab` and
  matching Linux clients. The first alert appeared after 19 seconds.
  Android ran the next check automatically 30 minutes 21 seconds later.
  Both texts opened once in order offline and stayed unique after
  reconnecting and reopening the original desktop. Revocation held.
  **Read saved activity** offers a single unlock after a linked alert.
  The vault checks for both incoming texts and linked replies in the
  same transaction. It opens the oldest matching page only when all
  reminders belong to one chat. Linux checks covered mixed reminders,
  an older page, and two chats with the router stopped. The UI fixture
  checked focus and a blank passphrase field. On GrapheneOS 17 emulator
  APK [`89d3f77a06db`](../clients/wobbegong-android/README.md#previous-test-build-results),
  two verified chats had new texts and one also had a linked reply.
  With the test router disconnected, both chats stayed closed until
  selected. **Read oldest activity** focused the Linux reply. The
  other chat stayed unread across another app restart. After removing
  the Linux device, the shared chat allowed receive and renewal while
  sending was paused. The other chat still offered **Write a message**.
  After renewal, the original desktop and the contact each received
  the next Android reply once.
  Check repeated scheduling and low-quota behavior on physical hardware.
  In a Linux TCP test with the original account closed, two copies left
  the router queue intact. With the router off and an unreadable slot
  between the copies, both texts opened in the correct chats. The
  daemon reported the storage problem alongside the new texts and
  replay added no duplicates. This partial recovery check still needs
  the Android lab build. On private phone
  resume, the app offers a shortcut for each chat with unopened live
  texts. Selecting a chat still requires a separate passphrase entry
  to read it. For one inbox, a stock Android 15
  emulator [ran the scheduled job](../clients/wobbegong-android/README.md#previous-test-build-results)
  and displayed a generic alert. Reopening offline canceled the job and
  cleared the alert. The saved chat showed the text once before and after
  reconnecting. The same checks passed on the GrapheneOS 17 emulator
  using [temporary Wi-Fi settings](../clients/wobbegong-android/README.md#prepare-wi-fi-on-the-grapheneos-emulator)
  with mobile data off. The app process stayed alive while its activity
  was closed. GrapheneOS 17 also ran one scheduled job for two inboxes
  with APK `82422f5a8c22`. Both chat shortcuts opened the correct text
  offline. Reconnecting each inbox added no duplicates and revocation
  held after reopening. Background calls and physical phone checks remain open.
- [ ] MOB-04 Verify reboot, Wi-Fi and mobile handoff, notifications, battery use and an in-place update on physical hardware.
- [ ] MOB-05 Check opt-in nearby discovery, interface selection and offline exchange. Keep Bluetooth and optional push under user control.
- [ ] MOB-06 Qualify broader Android hardware and document installation, update, recovery and support limits.
- [ ] MOB-08 [implemented] Offer clear per-device usage limits. Default cellular and secondary battery-device help off. Pause on low battery, thermal pressure or metered links.

Development builds of the signed trial offer [Version & updates](../clients/wobbegong-android/README.md#update-a-signed-trial)
before unlock, in Account and Vault and on startup failure. With an
unlocked vault, the app first offers to stay in chat or check the
passphrase. Continuing locks the vault, ends calls and clears drafts.
The user chooses when to contact GitHub.
The host browser and Java checks cover the entry points, navigation
rules and [update recovery guidance](../clients/wobbegong-android/README.md#if-an-update-stops)
for interrupted downloads, blocked installs, storage and package conflicts.
Both Android builds offer [Try again](../clients/wobbegong-android/README.md#if-wobbegong-cannot-start)
when startup fails. A retry starts a fresh locked session without
downloading an update. Local Java checks rejected duplicate taps, a stale
screen and attempts during another session. The signed APK, engine and
WebView recovery and in-place installation still need a device trial.

Android development builds can [share plain text to a DM](../clients/wobbegong-android/README.md#share-text-to-a-dm).
The user chooses an empty conversation and reviews the draft before sending.
The Android chooser and app switching still need a handset check.
When a new system file picker would clear drafts, development builds ask
before leaving the app. This includes drafts in other conversations.
Reusing an existing selection does not open a new system picker.

Chat and calls run in the foreground. Development routers can opt in
to a [non-consuming activity check](ROUTER_LINKS.md#check-for-waiting-mail-without-collecting-it).
The overlay library can ask one pinned private router whether the
device has waiting envelopes. The [Android notification trial](../clients/wobbegong-android/README.md#try-mailbox-notifications)
requires separate consent for a temporary schedule on the current Wi-Fi.
The Android job binds its socket to that network. The native worker uses
inherited pipes and cannot switch the check to the default connection.
A Linux-hosted Java bridge with the native worker isolated from the
network distinguished empty from waiting on a private router. Cancelling
before connection stopped the exchange. Two checks left the queued DM intact. Unlocking collected it
once and returned a receipt.

The [Linux router menu](ROUTER_LINKS.md#check-for-waiting-mail-without-collecting-it)
offers **off**, **checks** and **copies**. It shows both saved and running
permissions. With separate permission on the router and phone, the worker can
save a batch of sealed mail for up to eight hours. It leaves the originals
on the router. The last local check distinguishes a confirmed sealed batch
from activity without a copy. Both use the same private alert. If the
phone runs out of space during replay, the app keeps the sealed batch
with its original expiry and explains how to retry at the next unlock.
In a local trial, the recipient unlocked offline and read
the DM after the router stopped. Reconnecting collected the original
without adding a duplicate. Background calls, physical scheduling,
notifications and Wi-Fi changes still need work on an Android device.

On Android 10 and later, switching
to another app in split-screen stops the session even when both apps
stay visible. Local lifecycle checks exercised the loss of the active
window without a pause, returning to a locked session and keeping the
picker result through a delayed pause. Test split-screen and the picker
on a handset before relying on these transitions. Authorized background
delivery remains open.

The Android trial labels its local default **Phone only** and hides
remote host fields until the user enables Router only. In Chats, **Set up
a router** opens a suggestion without saving, scanning or connecting.
After saving, **Continue router setup** returns to the restart action.
After restart and unlock, **Choose a router** opens the host field.
With a saved router and no connection, **Review saved routers** opens
the reconnect control or explains an existing pause. A Linux-hosted
mobile trial exchanged encrypted DMs, stopped and restarted the router,
then checked that reviewing a manual disconnect left the pause in place.
Opening the list triggered no connection or Wi-Fi search.
The hosted phone check covered signup, the saved choice and returning to Offline.
After saving network settings, the Android trial offers **Restart now**
with a confirmation that calls end, unsent drafts clear and the vault
locks. A Linux-hosted Android engine reopened locked with Router only
active and the same test vault. The native confirmation and app lifecycle
still need a physical device check.

On a trusted Linux router, [show a QR invitation](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#share-a-router-invitation)
with `wbg router invite --qr`. A local decoder read the running test
router’s exact address, port and public key from the terminal. The QR
option refused loopback addresses and redirected output. This gives the
phone a router pin. Account enrollment and a phone camera trial remain open.

When clipboard access fails in **Mesh**, the shared client rechecks
the saved router against the live connection before offering manual
copying on one line. The gateway check covered a delayed refusal, a
changed key and clearing the invitation when focus moved away.
Pasting an invitation into **Home relay** shows only its address.
The hosted phone check kept the key through an IPv6 port change,
required a new choice after a host edit and ignored a delayed preview
after closing and reopening Mesh.

Each newly generated contact invite now describes its own route, even
if the sender connects later. The Android engine on Linux showed a
direct invite warning and opened the router setup suggestion without
saving. Router only rejected that type of code and exchanged messages
with a fresh router invite. The label does not certify reachability.

The Android trial offers a [single Wi-Fi search](../clients/wobbegong-android/README.md#find-your-first-router-on-wi-fi)
for the first router. The phone asks before broadcasting on its default
Wi-Fi interface. Replies only suggest an address for fingerprint review.
After the socket closes, the app watches for network changes for up to
30 seconds. Simulated changes cleared the suggestions, closed an open
fingerprint review and prevented selection. A delayed alert for the old
search did not interrupt a fresh review.
The development [offline code exchange](TRANSPORTS.md#offline-message-codes)
connected a Linux CLI to a private Android session. Two Linux-hosted mobile
engines also exchanged one offline DM and a delivery receipt using separate
390-pixel Chromium views. Ordinary paired browsers had no access. A physical
phone still needs checks for consent, interface changes, discovery, clipboard
behavior and offline exchange.

The Android trial has [per-device limits](../clients/wobbegong-android/README.md#limit-storage-and-transfers)
and pauses optional media transfers. **Why paused?** displays the first
unmet condition in Android without sharing the reason with the engine
or browser. A damaged phone limit leaves the vault accessible and files
intact. The temporary storage limit is 1 MiB if that value is damaged.
A damaged router limit turns off automatic copies until the owner saves
a new limit. When the test engine paused optional transfers during a
wait for the vault, it denied the next part for the second destination.
The first remained eligible until the copy limit fell to zero.
The host engine, phone-sized browser and Java policy checks
cover the controls. Confirm the native dialog and actual power and network
transitions on a physical phone before marking MOB-08 verified.

**Exit** — A linked GrapheneOS phone receives messages independently and
keeps the same account through restarts, network changes and updates.

## MEDIA | 4. Improve calls and playback

- [x] MEDIA-01 Check encrypted file previews, voice notes and GIF search with keyboard, touch and reduced motion. Collapse long codes and copy the full value on request.
- [x] MEDIA-02 Separate session playback from offline retention. Queue saves with per-item progress and cancellation. Recover partial saves.
- [ ] MEDIA-03 Improve adaptive playback, source switching, formats and hardware decoding. Development builds [warn before full video transfers](MEDIA.md#video-transfer-and-playback). Keep YouTube in its consented official player with provider ads and availability.
  Uploaded videos support [range retries](MEDIA.md#resume-an-offline-save)
  and failover between approved sources. In development builds, directly
  uploaded MOV, M4V and MKV files also support authenticated byte ranges.
  Chromium loaded a VP8 MKV through the Linux-hosted Android engine and
  the original download matched byte for byte. When Android pauses
  optional transfers, the engine reduces video read-ahead to one part
  per range. A stalled read caused no simultaneous request to a second
  router. A missing part still fell back to another authorized source.
  Desktop ranges retained parallel reads. Retry restores the last known
  position, speed and paused state if the player resets during a failure.
  A simulated browser reset left shared playback at the original position.
  Saved previews stayed local. A sender can pair a [smaller DM video](MEDIA.md#offer-a-smaller-video-in-a-dm)
  with the original. The receiver selected the smaller file without a
  provider lookup or full download of the original. Manual switching retains
  playback position and ends sync on the previous file. Viewers can opt in
  to one switch after three seconds of stalled playback. Pauses and
  synchronized sessions stayed on the original in the browser fixture.
  Local playback details show resolution and available frame counts.
  Automatic encoding, device codec coverage and hardware decoding remain open.
- [x] MEDIA-04 Synchronize play, pause, seek, late join and reconnect for uploads and authorized YouTube sessions.
- [ ] MEDIA-05 Replace periodic capture frames with endpoint-encrypted, congestion-controlled audio and video. Verify native capture, consent and reconnect.
- [ ] MEDIA-06 [implemented] Clear screen sharing on both ends after stop, permission loss or disconnect. Check stale frames across browsers and devices.

  The [enlarged screen](MEDIA.md#video-and-screen-sharing) now follows
  the selected presenter live. It has no attachment download action.
  In two Chromium sessions a synthetic screen changed color in the
  enlarged view and cleared on stop, track mute and presenter departure.
  New frames left manually collapsed controls closed. Physical capture
  and permission loss across devices still need verification.

- [x] MEDIA-07 Distinguish duplicate-send protection from view-once access while preserving existing APIs.
- [ ] MEDIA-08 Coordinate unopened, viewed, withdrawn and expired media across devices. Retire keys and disclose capture and deletion limits.
- [x] MEDIA-09 Provide quick device switching, mute, deafen, per-user volume and push-to-talk. Preserve mute through reconnect and device changes.
- [x] MEDIA-10 Run an encrypted group call. Show members, rotate access on joins and leaves and keep forwarding nodes unable to decrypt.

  Three local accounts joined one voice channel through a relay without
  a vault. They exchanged encrypted audio, left and rejoined. Removing a
  member from the Space updated both remaining rosters. Updated clients
  require signed responses to the current join and rotate per-recipient
  media keys on a change to the [call audience](MEDIA.md#space-call-audience).
  A missed leave expires after 90 seconds without a fresh announcement.
  This development protocol still needs independent review.

- [x] MEDIA-11 Let users select a screen, application, audio and quality. Offer simultaneous shares, a visible stop button and privacy protection for presentations.
- [x] MEDIA-12 Search authorized shared collections before contacting a provider. Strip known tracking from links without breaking signatures, offer the original and fetch previews only with permission.
- [ ] MEDIA-13 Preserve originals by default for downloads and seeding. [Original downloads](MEDIA.md#download-an-original-video) cover desktop, paired browsers and the Android development build. Check the Android system picker on a phone. Allow separately authorized lower-quality streams, cellular limits and temporary extra replicas for popular items.
  [Original image downloads](MEDIA.md#download-an-original-image) on Android
  use the system picker. The private gateway returned the exact GIF,
  rejected the wrong type or size and refused access after deletion.
  [Original video downloads](MEDIA.md#download-an-original-video) preserve
  the uploaded bytes in the desktop and paired browser. Android's export
  request and file type checks cover the extra containers. Verification
  with the system picker, automatic quality selection and temporary
  demand-based copies remain open. Senders can supply a smaller version
  explicitly. Sharing one file leaves its association with the other behind.
- [ ] MEDIA-14 Add temporary guest meetings, host controls, listen-only broadcasts and device handoff. Distinguish public streams and gate recording and transcripts on consent.

  Development clients support [private owner broadcasts](MEDIA.md#private-owner-broadcasts)
  in a room separate from the channel discussion. Any current member can
  listen. Only the Space owner can send audio, camera or screen frames.
  Guests, delegated presenters, device handoff, public streams and
  consent controls for recording and transcripts remain open.

- [x] MEDIA-15 Support gaming channels, per-channel transmit controls and accessibility shortcuts. Expose conflicting hotkeys and degrade video before voice.

[Channel controls](../clients/wobbegong-secure/README.md#voice-channels-and-gaming-shortcuts)
apply to the joined call in the focused client. Any Space member can join
a voice channel. Under local audio backlog, the sender skips pictures
before encoding. Transport congestion control remains under MEDIA-05.

**Exit** — Interrupted sessions recover, sharing ends visibly and recipients
can see whether content is temporary, saved or provider-hosted.

## NODE | 5. Manage the nodes you run

- [x] NODE-01 [released] Separate temporary forwarding, bounded mailboxes, expiring directory records and optional contributions from personal vaults.
- [x] NODE-02 [released] Honor the desktop contribution settings. Give an unclaimed router a suggested name, join a trusted network at boot and forward a real encrypted envelope after reconnect.
- [x] NODE-03 [released] Show inbound reachability, active and idle peers, uptime, last success and retry state. Count connections already open at startup.
- [x] NODE-04 [released] Enforce operator bandwidth, disk and retention limits. Provide pause, drain, stop and withdrawal controls.
- [x] NODE-05 [released] Claim a router or headless service with a short-lived code or QR invitation. Confirm both ends and reject replay or a second owner.
- [x] NODE-06 [released] List linked nodes with limited controls. Revoke lost devices or unlink without sharing messaging keys or replacing node identity.
- [x] NODE-07 [released] Track accepted, forwarded, delivered and expired traffic separately. Bound the history of eligible work before a claim.
- [ ] NODE-08 Verify independent receipts and credit eligible history once. Reject duplicates and self-generated work. Label unverifiable or expired activity.
- [x] NODE-09 [released] Enable bounded assistance on eligible devices. Scale defaults to free space, bandwidth and power. Explain each role and let users adjust limits or opt out. Keep paid work, computing and firewall changes off.
- [ ] NODE-10 Provide separately limited headless, container, NAS and Home Assistant deployment. Verify upgrades preserve node identity, configured limits and user storage.
- [ ] NODE-11 Show private per-device contributions by service and time. Separate verified capacity, assigned work and sponsorship. Avoid double credit and allow disputes.

In development builds, [pick a saved router by number](ROUTER_LINKS.md#pick-a-saved-router-by-number)
with `wbg nodes manage`. You can give it a private local name offline.
Viewing a live status or shared activity contacts only the selected router.

NODE-11 has a [private seven-day report](ROUTER_LINKS.md#check-whether-the-router-is-doing-work)
on each router. It separates message forwarding, mailbox activity, complete
encrypted copies and part reads, grouped by claim state. An operator can
[share live totals for one hour](ROUTER_LINKS.md#share-one-hour-of-router-activity)
with the linked account. Its counters start at zero and stop on unlink,
restart, expiry or local cancellation. On the account computer,
`wbg nodes report` shows one router’s shared activity and time left.
It requires a choice for multiple saved links and shows no counts
outside the sharing window. An optional [retrieval check](ROUTER_LINKS.md#verify-a-file-on-one-linked-router)
reads one authorized DM attachment only from that linked router. The report
separates verified bytes and elapsed time from router-wide counts. Neither
verifies capacity or awards credit. Independent receipts, sponsorship and
disputes remain open.

NODE-09 covers Linux computers explicitly set up as managed routers.
[Router Settings](ROUTER_LINKS.md#change-router-limits) shows the running
rates, storage limits and pause controls. Power and local link speed inform
startup defaults. Free disk space limits each new media copy. A desktop
chat install alone does not enable a router. Mobile power and metered-link
controls remain under MOB-08.

NODE-10 has [Linux hosting instructions](LINUX_HOSTING.md) and a rootless
router container. A signed v0.1.3 to staged v0.1.4 Manjaro upgrade preserved
identity, non-default limits and a three-chunk replica with its original
expiry. A fresh client recovered it with the sender offline. A transient
service enforced CPU and memory limits. Development builds also
[check router identity on startup](LINUX_HOSTING.md#when-a-router-cannot-verify-its-identity)
and [match the media database](LINUX_HOSTING.md#when-a-router-cannot-open-its-media-store)
to the saved router at startup and during offline compaction.
Upgrading an isolated v0.1.3 router with its media store unavailable
stopped before creating a replacement. Restoring the store preserved the
fingerprint and upload pause. The managed configuration record also caught
a missing database when the local record was unavailable. The original
drain setting survived restoration. The development
[mailbox check](LINUX_HOSTING.md#when-a-router-cannot-verify-its-mailbox)
rejected a missing, empty or switched mailbox volume. Restoring the
original let the recipient collect a queued DM once with the sender
locked. In a separate Linux mount namespace, the managed configuration
alone caught an absent mount and an empty replacement. Restoring the
original mount preserved the router fingerprint.
If a [running Linux router loses its mailbox directory](LINUX_HOSTING.md#if-the-mailbox-disk-changes-while-running),
queued delivery can continue in memory. A same-size substitute queue
remained unchanged through a new deposit, collection and expiry. The
router withheld storage confirmation until restart on the original disk.
During a live swap, `wbg router doctor` reported memory-only queuing.
The recipient collected the DM once from memory with the sender locked.
The warning cleared on restart and the router kept its identity.
If a [running Linux router loses its media disk](LINUX_HOSTING.md#if-the-media-disk-changes-while-running),
media reads and confirmations stop. A replacement mount stayed empty,
`wbg router doctor` warned until restart and the original disk reopened
with the same router identity. Replacing the database alone also stopped
media access. Two-router DM delivery and receipts still worked.
The development [isolated launcher](LINUX_HOSTING.md#change-the-isolated-routers-limits)
now uses saved router limits after restart. A disposable v0.1.3 profile
kept its identity, 38 MiB quota and 13-hour retention through migration.
Separate edits changed only the selected limits. Missing, linked and
malformed policies stopped startup after migration.
The [local Home Assistant router](LINUX_HOSTING.md#stage-a-local-home-assistant-router)
can now be staged from a trusted Linux amd64 build. In an isolated Linux
network, its unprivileged daemon started on loopback and reopened on a
private bridge with the same fingerprint, a 38 MiB quota and 13-hour
retention. A missing state folder stopped networked startup. The app
now offers the same three background mail modes on a private bridge.
Background mail starts off. Supervisor
installation, an actual app upgrade with stored data and NAS hardware
remain open.

**Exit** — A router contributes before registration, survives updates, links
later and loses remote privileges on revocation. Local counters alone earn
no credit. Keep payouts, markets and outside compute disabled.

## STORE | 6. Distributed storage and reuse

- [x] STORE-01 [released] Show total disk use by media, vault overhead, mailboxes, directory and other files. The 256 MiB default covers encrypted media blocks only.
- [x] STORE-02 [released] Enforce reservations during concurrent transfers, full disks and quota changes. Clean up after restart without losing pinned copies or messages.
- [x] STORE-03 Grant authorized recipients access to reusable encrypted objects. Preserve separate encryption when audiences cannot share access.
- [x] STORE-04 Require seeding consent and private availability announcements. Enforce operator limits, withdrawal, expiration and deletion scope.

  Development builds support [temporary DM sharing](MEDIA.md#share-a-local-original-temporarily)
  of a local original with one router. Consent expires on lock or after 15 or
  60 minutes. A private hint does not grant access or promise retention.
  Third-party pooled caching and service credit remain separate work.

- [x] STORE-05 Acquire permitted images and GIFs once with consent. Reuse saved copies, explain source loss and avoid public viewing identifiers.

  In development builds **Find another copy** skips missing attachments
  and checks later pages of saved DMs for the exact Commons revision.
  Each new source needs separate confirmation. Running out of saved
  copies never triggers an automatic provider request.

- [x] STORE-06 Prioritize local copies, then fetch verified ranges concurrently from healthy sources. Cancel duplicates, stale seeks and slow requests.
- [x] STORE-07 Prioritize rare blocks and resume missing ranges using a sparse block map. Stage and verify individual chunks before enabling unordered uploads.
- [x] STORE-08 Extend scheduled repair to independent hosts with bounded memory and final integrity checks. Replace lost replicas and honor deletions.
- [ ] STORE-09 Measure recovery, redundancy costs and verified storage service separately from cached availability. Apply the agreed personal storage rules.

  Development builds can [verify a full relay copy](MEDIA.md#verify-a-full-relay-copy).
  An explicit read measures recovery from one pinned source without using
  a device copy, an alternate router or persistent cache space. The local
  inventory offers this check separately from removal. A timestamp records
  when the read succeeded. Independent service checks and accounting
  for redundancy and personal allowances remain open.

- [x] STORE-10 Demonstrate Alice reusing Bob’s authorized GIF without contacting the provider. Deny unauthorized retrieval and explain when the last copy disappears.
- [ ] STORE-11 Offer local, mesh-only, hybrid and ephemeral history. Keep mesh-only content and previews off persistent endpoint storage. Explain offline and key-loss risks.

  Development builds offer [local DM timers](PRIVACY.md#local-dm-timers)
  for new messages. With two temporary accounts and only their clocks
  advanced, one app removed a new incoming message while running. The
  other removed overdue messages before showing history on unlock.
  Older messages and independent copies survived. Timed content still
  uses encrypted local storage. Mesh-only and hybrid history remain open.

- [ ] STORE-12 Allow voluntary personal or pooled sponsorship. Count physical replica or coding cost once, plus overhead and a configurable 10% reserve. Separate sponsorship from earned work.

  Development builds [estimate one or all DMs](MEDIA.md#estimate-storage-for-one-or-all-dms)
  locally. Choose one copy count for all saved DMs or each conversation’s
  saved goal with a fallback for DMs without one. If several messages
  refer to the same encrypted file, only the highest copy count applies.
  A three-account check budgeted four copies for three references to two
  encrypted files. Including a 10% reserve, the estimate fell from 75 to
  57 bytes when one contact was removed. Blocking kept the history in
  scope. Locking stopped estimation. The browser and CLI flag partial
  estimates beyond 4,096 references. The browser and CLI `--disk` option
  now model database pages for encrypted chunks, retention records and
  indexes. A separate measurement shows how much of the local media
  database is reusable. Actual remote allocation and sponsorship remain open.

- [ ] STORE-13 [implemented] Select independent replicas or erasure coding per conversation. [Per-DM goals and manual availability checks](MEDIA.md#encrypted-media-storage) show one reported copy out of three requested. Distinguish independent protection from reports by distinct keys.

  Development builds let each DM [choose destinations for new attachments](MEDIA.md#choose-where-new-dm-files-go).
  With a one-copy limit, a preferred standby stored both test uploads
  after restart. Blocking it left the unselected primary unused. A browser
  can compare the last detailed check with the current selection without
  contacting routers. It distinguishes complete copies elsewhere from
  selected routers with no report. Distinct keys alone cannot prove
  independent storage or separate operators.
  Under a copy limit, automatic uploads now try different host addresses
  first. Explicit DM selections retain their order. The browser warns
  about two complete copies on one address and still reports both copies.
  [Storage groups](MEDIA.md#group-routers-that-could-go-offline-together)
  can mark routers on several addresses that could fail together. With
  two attempts, a three-router check kept the primary and preferred the
  spare in another group. Saved labels survived restart and could be
  cleared offline. Grouping two routers with complete copies added a
  warning without another upload or probe. Clearing one label removed
  the warning. Both checks kept the reported count at two of three.
  When four addresses in one group stalled, the fifth router answered
  the availability check and supplied the requested video part. A read
  restricted to a different router still failed. Relabeling kept the
  current upload permissions for both DM and older clients. Changing
  destinations to **This device only** revoked both before the next
  part. The labels cannot establish operator independence.
  A DM can now [skip repeated hosts and storage groups](MEDIA.md#keep-new-copies-apart)
  on automatic uploads. Checks report both complete copies and how many
  meet the rule. Changing the policy retires the old comparison without a
  new network request. Operator independence still needs verification.

- [ ] STORE-14 Start repair on confirmed removal or critical loss. Handle temporary outages, grace, sponsorship and export before expiry without resurrecting erased data.

  The development [relay copy check](MEDIA.md#encrypted-media-storage)
  shows the earliest reported expiry and per-router dates so a reader can
  keep or transfer a file before expiry. Uploads and later checks agreed
  on the same deadline. A missing date promises no retention. When a copy
  would expire just after a scheduled probe, the next check can wait up to
  one extra minute to verify the loss. The date alone never starts an upload.
  A busy transfer or unavailable destination leaves the repair due for
  a later worker pass. Other permitted destinations can proceed while
  the exact approved address and key are unavailable.
  [Scheduled repairs](MEDIA.md#maintain-a-relay-copy-in-the-background)
  now show the last reported expiry and warn when a router with a complete
  copy is winding down. The warning and expiry survived reopening the vault.
  A check of two complete copies made no upload. Users can queue an offline
  save or choose another destination. A missing date stays unknown.
  A past date alone never proves deletion. Repeated requests keep the
  same schedule. A second DM pointing to the same encrypted file could
  not schedule a duplicate repair to the same destination. Deleting the
  first DM stopped the transfer. Starting from the remaining reference
  then required fresh permission.
  An elapsed [local DM timer](PRIVACY.md#local-dm-timers) now disqualifies
  that source even before cleanup. A vault check denied access to a file
  with only the expired grant, kept a separately granted file available
  and closed access when that last message was deleted.
  A [standby router](MEDIA.md#maintain-a-relay-copy-in-the-background)
  can take over a single scheduled file after the original router reports
  a complete copy and announces shutdown. The user selects one destination.
  A fresh read must verify the standby before the schedule moves. An
  outage alone leaves the original schedule in place. For sudden losses,
  users can approve an immediate move if the standby or this device has
  the complete file. Wobbegong reads the full file back from the standby
  before changing the destination. Unattended recovery from sudden loss,
  sponsorship and coordinated grace periods still need work.

- [ ] STORE-15 Support separate quotas on disks, NAS and authorized cloud stores. Check actual retrieval, owner withdrawal and correlated failures, including a whole operator going offline.

  A local trial stopped the sender and two of three routers together to
  simulate one operator going offline. A recipient with an empty media
  store saved the file from the remaining router and reopened all three
  parts after restart with no network. [Copy reports](MEDIA.md#encrypted-media-storage)
  warn when previously checked routers disconnect. Tied reads try
  different hosts before a second port. Availability checks use the same
  ordering. Four stalled ports on one host left the complete copy on a
  second host visible at its original position without downloading data.
  A [draining router](ROUTER_LINKS.md#change-router-limits) can warn
  readers checking a complete copy. In a mixed trial, v0.1.3 counted
  all three copies and the development client identified the one winding
  down. Explicit withdrawal left two complete copies. The recipient
  recovered the original bytes from a surviving router after both other
  routers and the sender stopped. Independent operators and separate
  disk, NAS and cloud quotas still need verification.

- [ ] STORE-16 Enforce conversation retention, edit and retraction windows across managed quotes, indexes and restores. Keep independent grants separate from revocable references.

  Development builds [refresh draft quotes and clear obsolete search results](PRIVACY.md#edited-and-deleted-messages).
  Delayed history and attachment searches did not restore the deleted item.
  Chromium closed its open image and cleared the download link while leaving
  a separate message available. Deleting the last authorized reference
  blocked cached previews and downloads on both sides of a relayed Space
  conversation. Deleting a DM cancels queued edits and prevents late
  retries from adding them back. The vault also checks for leftover
  edits on open. A signed DM removal request and local deletion now
  commit together where the mesh allows them. In a two-router trial,
  the recipient's vault redacted the original after 65 simulated failures
  and a sender restart. The sender reports a queued request or a local-only
  deletion. Transport success cannot confirm erasure on another device.
  On receipt, a bounded encrypted queue holds authenticated
  edits that arrive before the original DM. Deletion and contact blocking
  clear pending edits. [Delete for me](PRIVACY.md#delete-for-me) clears a
  received DM from the local vault without changing the sender's copy.
  [Local DM timers](PRIVACY.md#local-dm-timers) also cancel queued edits
  and reactions. The sender rechecks the deadline before forwarding.
  Turning a timer off preserves overdue deadlines until cleanup, so it
  cannot restore an expired attachment or release a queued edit.
  Development builds show each DM’s actual local deadline. The vault
  supplies the cutoff time for cancellations across paired browsers.
  After a missed removal, reconnecting cleared an inactive DM's cached
  search excerpt. An inventory reply delayed past deletion could no
  longer restore the filename or its actions.
  Development clients defer [Space history replay](PRIVACY.md#when-space-history-is-missing)
  and replacement snapshots if they cannot merge an earlier deletion.
  They recheck the previous record after upload. A partition may still
  conceal a newer change.
  Shared retention policies, edit and retraction windows and full restore
  checks remain open.

**Exit** — Authorized reuse and recovery work under bounded storage, including
when a peer leaves. Follow the [shared storage decisions](DISCORD_COMMUNITY_BETA_PLAN.md).

## COM | 7. Communities and Discord

- [x] COM-01 [released] Unify invitations, visual safety-code checks, blocking, reporting and removal. Explain recovery choices during signup. Development builds offer [contact blocking](PRIVACY.md#development-build-after-v014--blocking-a-contact), [private report previews](PRIVACY.md#development-build-after-v014--private-dm-reports) and [reversible removal](PRIVACY.md#remove-or-restore-a-contact). Restoring keeps the block. Reports require manual sharing.
- [ ] COM-02 List active sessions and devices. Contain compromise, rotate credentials, end sessions, warn trusted contacts and show revocation progress.

The host can [list and revoke browser sessions](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#if-a-paired-browser-is-lost-or-untrusted).
Development builds show both live event streams and current vault access.
If the browser missed a lock while disconnected, a locked response on
reconnect clears its private view and drafts. The browser stays paired.
A late response from an older session cannot close a newly unlocked one.
Two idle browsers could have different access after one unlocked the vault.
The owner can also check for unused pairing and desktop launch codes.
Revoked IDs disappear from the list.
Use [revoke-others](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#keep-one-trusted-browser-connected)
on the original host to keep one live browser and disconnect the rest.
This also cancels unused manual pairing and desktop launch codes. A stale
or disconnected session cannot serve as the browser to keep.
In development builds, [browser handoff](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#switch-to-a-replacement-browser)
requires an active replacement connection to the same unlocked vault.
Two separate browser profiles confirmed that the old one returned to pairing
and the replacement kept access. This still requires the original host.
The host confirmed that `wbg ui revoke-access` disconnected two browser
profiles and cancelled one pending code. Both returned to pairing while
the host stayed unlocked. A repeat reported zero sessions and zero codes.
Development builds also add `wbg ui lockdown` for this vault. The owner receives
counts of disconnected browsers and cancelled tickets plus a lock
confirmation. With `wbg ui replace-browser --revoke-all`, the owner can also
issue one five-minute code after lockdown. The replacement browser must
unlock the vault itself, even if the owner has reopened it on the host.
Linux also supports [offline passphrase changes](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#change-a-vault-passphrase).
A failed snapshot write left the original intact. After a successful change,
the same account and history reopened with the new passphrase.
[Recover access](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#warn-contacts-about-suspected-account-misuse)
offers a generic warning to send separately and a temporary checklist of
verified, unblocked contacts. Once the vault is secure, **Draft DM** can
prepare a warning for one contact. It leaves existing drafts alone and
waits for manual review and sending.
On Android the [phone recovery guide](../clients/wobbegong-android/README.md#if-you-are-unsure-of-your-passphrase)
offers a passphrase check without leaving the app or locking an open
vault. On the original account, **Recently revoked** shows the number of
contacts with outstanding notices per device. Linux checks covered
multiple routes to one contact, restart, receipt loss, acknowledgement
and blocking. A local refresh preserves an in-progress review. Zero
pending does not establish delivery to every contact or a remote lock.
Account key rotation and lost-device revocation across independent
installations remain open.

- [ ] COM-03 Finish encrypted channels, groups, threads, roles and search. Display effective audience, external participants and forwarding permissions.

  Development builds show the known Space audience on channels and thread
  replies, label members outside the contact list, and hide membership
  changes when disconnected or missing ownership information. Only the
  owner can add or remove members and [create channels](PRIVACY.md#who-can-create-channels).
  New invitations and channel updates carry a separate owner signature
  for the exact directory and membership. On older invitations, channel
  changes wait for the signed network record. The paired browser and Android trial
  require a [current invitation review](PRIVACY.md#review-a-space-invitation).
  The daemon rechecks both IDs, the displayed Space name, older record
  warning, recipient details and full roster before granting access.
  Interactive terminal invitations show the full account ID
  and require a typed decision. Use `--review` to prevent direct grants
  when input is redirected. The daemon rejects a changed roster even
  within the same epoch.
  [Thread drafts](PRIVACY.md#replies-in-space-threads)
  stay with their original conversation during delayed sends. Replies remain
  reachable when the original post is deleted or missing. Organization
  boundaries, delegated roles and enforceable forwarding controls remain open.

- [ ] COM-04 Rotate membership keys and enforce current access across history, media, caches and linked devices. Block backfill after a ban.

  Development builds recheck the signed invitation roster and epoch, and
  validate Space membership for channel messages, edits, reactions, deletion
  notices and typing. A queued invitation for a removed member expired while
  an independent Space invitation to the same contact remained retryable.
  A router may already have accepted earlier traffic. A recorded
  [Space removal](PRIVACY.md#development-build-after-v014--space-removal)
  also blocks stale media reads and resends across restart. Separate DM
  references survive. Removed members stay excluded across an owner restart.
  The owner must separately allow invitations again and then issue a fresh
  invitation. Lifting alone grants no access. Development builds check
  available signed removals before local admission and use separate
  network records for each new Space from one owner. [Older Spaces can
  collide](PRIVACY.md#older-spaces-and-missed-updates). Reviews warn about
  older records and block known conflicts even offline. An accepted
  record stays fixed through updates. In a paired browser, the first Space
  from a v0.1.3 owner opened after review. The second remained dismissible
  offline. The CLI also warned about the conflict. Existing collisions
  remain unresolved. History and media transfers recheck the active vault
  session and membership during a fetch. Leaving and rejoining at the same
  epoch cannot authorize an earlier transfer to update the new session.
  Linked-device enforcement and historical backfill policy still need work.

- [ ] COM-05 Record affirmative agreement to versioned rules. Enforce export, retention, erasure, moderation, appeals and audit permissions.

  Development clients [check original Space posts](PRIVACY.md#check-an-original-space-post)
  on receipt and when reading shared history. The signature covers the
  author, Space, channel, thread, reply, time, text, attachment details
  and preview. Older unsigned originals are labeled **Unconfirmed post**.
  An edit or removal retires the original proof in the current vault.

  Development clients [verify edited Space text](PRIVACY.md#check-an-edited-space-post)
  in live messages and shared history. An edit must match the channel,
  author, message, text and timestamp. Unsigned history can show an
  unconfirmed first copy but cannot overwrite an existing post. The edit
  signature covers replacement text only. Reactions and removals in shared
  history still lack separate author verification.

  In development builds, recipients [review Space rules](PRIVACY.md#before-joining-a-space)
  before activating a pushed or pasted invitation. The vault records the
  accepted version with membership. An existing membership never implies
  consent. Members can [remove a Space locally](PRIVACY.md#remove-a-space-from-this-vault)
  after confirmation. This clears local channel history, keys and queued
  sends. A restart left the Space closed. Earlier approval could neither
  restore it nor remove it after a fresh rejoin. The owner still controls
  their roster and grants the wrapped key before local review.
  A separate [personal export](PRIVACY.md#save-your-own-space-posts)
  saves current text written in this vault and counts unconfirmed posts
  attributed to the account. The Linux-hosted Android gateway accepted
  the same file selection after restart and unlock. It rejected a different
  account and the old choice after leaving and rejoining.
  New Spaces may add fixed owner-written house rules. Membership signatures
  bind the text and the recipient must agree separately. A change or
  omission failed review, while a signed removal still took effect when
  the text was missing. The Android system picker, later changes to rules,
  earlier-post choices and the remaining policy controls are open.

- [x] COM-06 [released] Preview selected Discord channels, omissions and duplicate counts. Resume interrupted imports and preserve observed versions and deletions.
- [ ] COM-07 Verify a permitted ongoing source and each viewer’s eligibility. Pause on uncertainty and revoke stale access. Exclude Discord DMs and private groups.
- [ ] COM-08 Select export, Markdown, wiki, gaming and Git tools from user feedback. Check recording consent, extension isolation, API, bot and federation permissions.
- [ ] COM-09 Support personal, work and temporary identities with optional recovery. Restrict management of company accounts to their disclosed scope and prevent cross-profile leaks.

  The development launcher, daemon and CLI reject [conflicting vault choices](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-which-vault-will-open).
  Both argument orders stopped before creating files. A conflicting lock
  command left the intended account unlocked. A misplaced folder option
  cannot become a DM or channel post by accident.

  The packaged Linux launcher opens a named account with
  `wbg --profile work desktop`. Creation requires `--new` and an unused
  or empty profile. A missing account never starts signup implicitly.
  Named launches use per-vault Chromium storage or private Firefox windows.

  Development builds keep [automatic DM video saving](PRIVACY.md#automatic-dm-video-saving)
  separate for each vault in a browser. Chromium opened two accounts
  with the same name at the same address. An older browser-wide opt-in
  was ignored. Enabling it for the first vault left the second off.
  Reopening the first vault restored its own preference. The label stayed
  out of locked status responses and the browser settings export.
  Company management and temporary identities remain open.

- [ ] COM-10 Offer owner, shared and delegated governance, succession and approval for destructive actions. Resolve disconnected policy conflicts without restoring revoked access.

  Development builds require the owner to [review a member removal](PRIVACY.md#development-build-after-v014--space-removal)
  in the browser and CLI. The daemon checks the account, Space, current
  roster and contact details again before rotating keys. Even a new
  invitation within the same epoch invalidates an earlier review. The
  trusted host API retains direct removal for existing integrations.
  Shared approvals, delegation, succession and offline policy reconciliation
  remain open.

- [x] COM-11 Preserve permitted server structure, threads and history across authorized imports. Distinguish conflicting observations, source edits and gaps without counting replicas as witnesses.
- [x] COM-12 Show private archive, shared migration and ongoing sync separately. Require the actual author’s permission to publish outward and offer a source-app fallback.

Development builds [compare private exports](IMPORTS.md#current-implementation-boundary).
They preserve a thread's parent across sparse imports, flag text conflicts
and count missing reply targets in the full local channel. Copies add no
witnesses. **Reply in Discord** checks the exact saved row locally
before offering to open or copy a source link. A committed reimport
invalidates the other paired browsers' views. A removed message has
no reply link. The user signs in and posts through Discord, which
checks their current permissions.
Shared migration, live sync and posting from Wobbegong remain unavailable.
Any future posting connector needs the actual author's current authorization.

**Exit** — A membership change affects new and historical access consistently.
Honor the [community and Discord decisions](DISCORD_COMMUNITY_BETA_PLAN.md)
and the [existing import formats](ROADMAP.md#discord-style-dataset-imports).

## EXT | 8. Platforms, interface and integrations

- [x] EXT-01 [released] Extend signed Linux installs to more distributions through one bootstrap. Add portable and unattended profiles. Linux v0.1.4 includes [read-only diagnostics](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-local-status) and [package repair](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#repair-an-installed-linux-package). Isolated pacman and APT transactions restored a missing CLI.
- [x] EXT-02 [released] Provide signed release channels, restart scheduling and verified peer or offline updates. Require separate consent for whole-system upgrades and preserve compatible recovery state.
- [ ] EXT-03 Transfer selected settings and encrypted backups across devices without reviving deleted content, cloning node identities or exposing recovery secrets.

  [Browser settings transfer](../clients/wobbegong-secure/README.md#transfer-browser-settings)
  copies the selected theme, accent, layout and quiet hours. The
  receiving browser previews each change and can skip any of them.
  A stale preview leaves the code available for review. The Android
  development app saves these four settings across local port changes.
  A Linux-hosted phone engine and a fresh browser session restored them
  after a locked restart. An unrelated preference and a stale write were
  rejected.
  Leave layout unchecked when copying to older builds. Linux development
  builds can [create a chat snapshot](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#make-a-stopped-chat-snapshot).
  A stopped chat and its selected settings matched the staged copy.
  Overwriting the snapshot, selecting it for login and launching it all
  failed. The Linux folder picker and CLI now identify an unverified
  snapshot separately from a selectable vault. Partial copies, conflicting
  salts and a linked marker stayed invalid. The snapshot contains
  sensitive account data. It excludes the
  node key, IPC credentials and attachment store. There is no automatic
  restore or replacement enrollment.
  You can [check a stopped vault copy](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-a-stopped-vault-backup)
  without selecting or migrating it. The optional `--match-account` check
  rejected another account’s backup with the same passphrase. Neither
  ID appeared in the output. Even without an ID from the original client,
  the check now compares the saved chat identity with the recorded ID.
  A different valid identity under the same ID and an unreadable identity
  both failed. A matching older 64-byte identity and a current chat backup
  passed without changes. The optional [local DM file check](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-saved-dm-files-in-a-backup)
  authenticates saved attachments under the backup’s recorded permissions.
  A read-only trial counted two references to one file once, distinguished
  an absent file from a damaged middle part and refused linked databases
  and pending journals. The files and their modification times stayed intact.
  The optional [comparison with a stopped original](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#compare-a-backup-with-the-original-vault)
  matched the two encrypted core files before a local DM deletion,
  caught the difference afterward and matched a fresh copy. A pending
  journal on the original stopped the check. The optional [client settings
  comparison](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#compare-saved-client-settings)
  detected a missing Offline preference, local-only upload setting and
  router upload restriction separately. An extra transit list and a linked
  preference also failed. The comparison cannot determine which copy is
  newer or verify device identity. A separate [encrypted DM attachment backup](MEDIA.md#back-up-an-encrypted-dm-attachment)
  can repair a local file only when the unlocked vault still has the live DM.
  Full account transfer, freshness when the
  original is unavailable and replacement device enrollment remain open.

- [x] EXT-04 Expose a versioned carrier API and manual encrypted import and export. Support fragments, one-way delivery, delayed acknowledgments and duplicate rejection.

The [offline file commands](TRANSPORTS.md#offline-dm-files) in Linux
development builds carry a pending plain text DM between two established,
verified contacts. The sender keeps the encrypted message queued until a
recipient proof arrives. This is an explicit WBG0 file transfer. The
separate native v1 carrier still needs production integration and review.

- [x] EXT-05 Scope transport, storage and publishing permissions separately. Let users choose routes and external services. Test delivery when the normal route disappears.

  Development builds separate [router media permissions](MEDIA.md#stop-uploads-to-a-router),
  [public handle publication](ALPHA_SECURITY_BOUNDARIES.md#public-handles-in-development-builds)
  and [approved routes](PRIVATE_ROUTER_DIRECTORY.md#use-a-backup-path-for-dms).
  A backup route cannot start publishing a handle. During a local outage,
  DMs switched to an approved path, queued when both paths went down and
  arrived in order after recovery. An excluded primary still routed while
  a standby stored the attachment. [External searches](MEDIA.md#images-in-direct-messages)
  require a separate choice of provider.

- [ ] EXT-06 Provide sandboxed extensions, scoped bots, signed webhooks and revocable automations. Reveal any plaintext recipient and require approval for expanded access.
- [ ] EXT-07 Add an optional unified inbox, verified links between platform identities, independent clients, accessible exports and provider-specific permissions.

  The development [Unread view](PRIVACY.md#unread-conversations) combines
  saved DM counts and session-local channel counts in the open account.
  Opening the list left the covered DM unread. A removed Space stayed
  inaccessible through a stale row. At 360 pixels wide, opening a DM
  left an older unseen message unread until **First unread** displayed
  it. Other providers, identity linking and independent clients remain open.
- [ ] EXT-08 Build a light native desktop experience with optional browser access. Offer simple and advanced layouts, declarative themes, search, quiet hours and per-device privacy controls.

  The shared UI has [Simple and Advanced layouts](PRIVACY.md#browser-layout)
  and [quiet hours](PRIVACY.md#development-build-after-v014--quiet-hours)
  per browser address. **Account and Vault** accepts a theme and a separate
  named accent. The pairing page reads both before the app loads. Chromium
  checked Inspector access at desktop, tablet and phone widths, and the
  three accents across all four themes. The full native tools now include
  separate Setup, Open and Recovery menu entries. A daily native chat
  client and more flexible custom themes remain open.

- [ ] EXT-09 Measure idle CPU, memory and battery use. Reduce background work under load. Verify keyboard, screen-reader, touch, contrast, motion and localization support.

  An [idle Linux check](LIMITATIONS.md#operations-governance-and-evidence-limits)
  found repeated notifications for unchanged Spaces. Development builds
  suppress those duplicates while still accepting channel changes and
  enforcing membership revocations. DM receipts update the badge and
  delivery actions in place. A gateway check preserved the same message
  and media cards across a hidden tab, another chat’s receipt and a visible
  delivery confirmation. Reactions now update individual controls in
  conversations and threads. The same check preserved playback cards
  and keyboard focus while deferring hidden reaction updates. It did
  not measure power savings.
  Message edits keep focus and selection
  during live updates. Chromium checked keyboard editing in a channel and
  thread, and touch targets at a 390-pixel viewport. Simulated composition
  keys did not send, save or discard drafts. A Chromium fixture checked
  selected pairing, account, trust, receipt and action controls across
  four themes. Text reached 4.5:1 and focus rings exceeded 3:1. Reduced
  motion disables transitions and hides the moving call level meter.
  Turning it on stops open GIFs. Chromium checked keyboard focus, manual
  playback and reuse of the saved preview without a second download.
  In development builds, a rejected browser pairing code returns focus
  to the empty field with the error and expiry instructions. A full
  session list focuses the limit notice instead. The development
  [pairing page](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#manual-browser-pairing)
  uses built-in English and Spanish text. Chromium checked regional
  language preferences, fallback, keyboard retry and first-frame colors
  at a 375-pixel width. The main app is still in English. Physical input
  methods and screen readers still need verification.

- [ ] EXT-10 Separate view-only sharing from remote assistance. Require explicit grants, visible controls, an immediate stop and separately enrolled unattended administration.
- [ ] EXT-11 Review source licensing, contributor rights, branding, interoperability and independent distribution. Document maintainer delegation, succession and release-key recovery.

EXT-01 also includes [unattended setup](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#unattended-setup)
in the same development installer. Isolated fixtures exercised all three
roles, private listener defaults, saved settings, failed setup and separate
Arch upgrade consent. A signed pacman desktop install passed with a local
mirror and simulated login and sudo in a Manjaro namespace.

The [portable desktop](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#portable-desktop)
uses the same installer without administrator access. A signed v0.1.3
install on Ubuntu 26.04 restarted locked and reopened the same account.
An isolated Manjaro trial upgraded v0.1.3 to the staged v0.1.4 package
and preserved the account identity. It rejected tampering, a swapped
version, a linked target, an update while running and a downgrade. Both trials
used the browser launcher without opening a window.

On a clean Ubuntu 26.04 x86-64 guest, the development installer used
APT to install the signed v0.1.3 package with no prompts. Under a
restrictive umask it recognized the original private feed file and made
the official source readable. The headless UI used loopback TCP 28421.
The router listened on private TCP 19410 without an upstream. Neither
role enabled automatic upgrades. Restart preserved the router identity
and locked the client. Removal kept the router state and configuration.

EXT-02 adds [one-time service restarts](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#schedule-one-restart).
A disposable systemd user timer restarted a running test service, left
a stopped one alone and supported cancellation. The CLI checks headless
lock consent. An [offline APT transfer](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#offline-apt-update)
updated an isolated package root from the signed v0.1.2 to v0.1.3,
refused altered bytes and a downgrade, and kept unrelated lists. The
Ubuntu 26.04 guest used a user-owned APT root before installer support
was added. A network-isolated [portable update](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#offline-portable-update)
from signed v0.1.3 to staged v0.1.4 recovered an interrupted switch and
reopened the same account. Altered files, links, pipes, replay and downgrade
were rejected. Arch and Manjaro system upgrades still require separate
consent and an online pacman transaction.

Development [portable channels](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#signed-portable-channels)
check both the signed 30-day index and the selected package. Stable and
preview use separate keys and profiles. Isolated tests rejected mixed
profiles, a wrong signer, expired metadata and a substituted package.
Staging the Linux v0.1.4 archive with a disposable preview key installed
only the preview profile. Neither channel index is published. Broader
failed-upgrade recovery remains under PROD-04.

**Exit** — Ship useful slices independently. The v0.8 integration target
keeps native messaging usable without a specific third party or plugin.
Check Windows, Linux ARM64, Home Assistant and Apple readiness in PROD-07,
PROD-08 and PROD-06. A platform decision does not establish support.

## BETA | 8. Invited Beta (v0.9)

The [known limitations](LIMITATIONS.md) distinguish the public Linux release
from separate platform trials. The v0.1.4 fixes include router setup
and DM diagnostics, keyboard
navigation through dialogs and less background work in hidden tabs.
Chromium checked focus, reduced motion and phone layout. The gateway
check covered suspended video status polling, resuming route diagnostics
and reaching Stop while presenting. Physical phones, assistive technology
and the invited Beta review remain separate checks.

- [x] BETA-01 Resolve selected Alpha feedback on usability, performance, accessibility and reliability. Publish known limitations for the candidate.
- [ ] BETA-02 Run a bounded cross-platform check of invitations, encrypted DMs, offline delivery, recovery and lost-device revocation.

  A Linux-hosted Android engine in Chromium and a separate Linux client
  used a loopback router on TCP 19410. The phone checked the host fingerprint
  and rejected a prior direct invite with guidance to request a fresh code.
  A new code disappeared on acceptance, contact safety codes matched and
  one DM arrived each way. In a follow-up at `fd3c74d`, the phone engine
  stopped and a Linux browser handed off the unlocked vault to a second
  browser. The old session lost access. Lockdown disconnected the
  replacement. After a router restart with the desktop stopped, the
  phone retrieved a queued DM. The desktop reopened its original vault
  and received the reply while the phone was locked. Both senders received
  confirmations and each account retained four distinct messages once.
  The shared client now warns when different accounts use matching
  display names. With two such contacts, verifying one left the other
  unverified. Search and pending delivery still identified the selected
  account after a name change. This covers separate accounts and browser
  revocation on the original host. Physical devices,
  replacement enrollment and lost-phone revocation remain open.

- [ ] BETA-03 Verify operator setup, monitoring, backup, restoration and updates with an independent host. Use diagnostics that exclude private content.

  [Two-router DM diagnostics](ROUTER_LINKS.md#if-messages-only-travel-one-way)
  show each operator what to check without sending probes or including
  addresses, identifiers, message details or counts.

  An isolated Linux trial with the default managed layout refused both
  an empty state disk and a complete profile from another router. Restoring
  an encrypted cold backup returned the original fingerprint on TCP 19410.
  In a [hosted data check](LINUX_HOSTING.md#check-hosted-data-after-restoring-a-router)
  at `2e9f2e2`, the restored router retained media limits and expiry,
  delivered a queued DM once and served an authenticated three-part file
  with the sender offline. A [short mixed workload](ROUTER_LINKS.md#resource-limits-and-remaining-risks)
  also passed. Before startup, `wbg router verify-mailbox` checks a
  stopped Linux router or its restored mailbox without rewriting it.
  A read-only trial reported the same torn queue twice with unchanged
  bytes and modification times. It refused a running router, a different
  fingerprint, linked queue files and a mismatched volume marker.
  The optional `--against ORIGINAL_DIR` comparison also caught a missing
  queue, a one-second expiry change and a one-byte difference in a file
  whose size and timestamp still matched. Comparing a profile with itself
  failed.
  After restart, the original delivered the queued DM once.
  `wbg router doctor` warns when startup could only read part of a mailbox
  queue. A busy TCP port leaves the queue intact for the next
  launch. In an isolated network, the [nearby discovery report](ROUTER_LINKS.md#check-whether-the-router-is-doing-work)
  identified a busy UDP 19410 while TCP stayed reachable. Discovery
  recovered on its next 15-second retry without a restart. Draining
  paused replies and disabling discovery left the UDP port free.
  Repeat recovery with an independent operator and durable storage.

- [ ] BETA-04 Record the exact build, environments, results, blockers and owner decision under B-02 before expanding invitations.

**Exit** — The owner approves the exact candidate for a wider invited group.

## PROD | 8. Production review (v1.0)

- [ ] PROD-01 Commission independent review of cryptography, permissions, recovery, routing, metadata, storage, deletion, updates and operations for the candidate.
- [ ] PROD-02 Resolve findings and recheck affected paths. Assess capacity, abuse resistance, reliability under failures, accessibility and privacy.
- [ ] PROD-03 Reproduce signed artifacts with dependency inventories and build provenance. Review licenses, distribution rights and update trust.
- [ ] PROD-04 Demonstrate recovery after a lost device or failed update. Stop unsafe rollout, notify users and issue a compatible signed revision without losing data.
- [ ] PROD-05 Assign signing, security reporting and incident owners. Document response targets, disclosure, key rotation and user notification.

The development [Linux release tools](../packaging/wobbegong-secure-linux/RELEASE.md#verify-a-complete-linux-release)
check the inventory before signing and bind the final assets to a specific
source commit and package revision. Stable and preview staging reject
a release version that differs from the local daemon in the source
lockfile and build inventory. A packaging-only revision can still advance.
Staging checks the inventory, ten embedded UI assets, Linux menu entries,
service templates and layout generator against that commit. This prevents
an older binary from shipping with launch commands it cannot run.
Staging also compares each
program's Linux loader, dependencies, symbol versions and relocation flags
with its inventory. All three programs in `ddaabf5` matched, with a combined
glibc requirement of 2.39. Using a disposable key and the earlier
`5ead7d1` archive, two staging runs produced byte-identical Debian and Arch
packages and fresh feed metadata. [Linux staging](../packaging/wobbegong-secure-linux/RELEASE.md#prepare-a-release)
matched 220 registry entries to the source lockfile and notice index.
Both `5ead7d1` and `ddaabf5` lack notice text for `rc-zip` and
`rc-zip-sync`, and their headers mention private testing. The development notice generator
now includes both [upstream license texts](../licensing/rc-zip/README.md)
for these exact versions. Regenerating the index for the same 220 registry
entries left no missing third-party text. Seven workspace crates still
lack a Cargo license declaration. The license and update trust reviews
remain open.

**Two clean Linux builds of `d93be4b` matched.** Each offline build used a
fresh Cargo target and output directory with the same internal paths,
source checkout and toolchain on one x86-64 host. The
[pre-signing check](../packaging/wobbegong-secure-linux/RELEASE.md#compare-two-builds-before-signing)
validated both archives and CycloneDX inventories and found them identical
byte for byte, including all three executables. The earlier `ddaabf5`
rebuild differed in all three binaries. One difference was the OpenSSL
build time. The development builder now passes the commit timestamp to Cargo.
Independent reproduction of a signed release remains open.
The [release verifier](../packaging/wobbegong-secure-linux/RELEASE.md#compare-a-separate-source-build)
can compare a new archive and inventory against a signed release record.
Linux 0.1.4-3 is the first public release with this record.

The [portable installer](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#signed-portable-channels)
starts the signed desktop offline with a disposable profile before it
switches versions. A signed test build that failed at startup left the
previous version and data intact. A corrected revision installed, and a
separate offline v0.1.3 to staged v0.1.4 update reopened the original
test identity. In an isolated feed, a [signed portable pause](../packaging/wobbegong-secure-linux/RELEASE.md#pause-a-portable-channel)
stopped downloads and blocked a replay of the withdrawn index. Exact and
offline installs honored the saved restriction. A higher signed revision
preserved the profile. The [manual notice check](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-a-portable-update-notice)
identified affected installs and a newer offer without downloading a
package. A fresh login that missed the pause learned the withdrawn range
from the correction and refused the older online and offline packages.
Renewal kept the restriction and rejected changed package bytes.
New [portable launchers](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#if-portable-updates-are-paused)
check the saved restriction offline. The isolated launcher refused
a paused stable version and a linked or malformed record. Preview and
a corrected stable revision opened with their separate profiles intact.
The stable portable channel is public. Preview remains private.
In isolated APT and pacman checks,
[package repair](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#repair-an-installed-linux-package)
withheld restart guidance when the installed version was wrong or a required
executable was missing. Newly [scheduled restarts](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#schedule-one-restart)
recheck the installed revision and executable versions before requesting
a restart. Existing timers need cancellation and rescheduling to gain this
check. Immediate restarts use the same package checks. The CLI withholds
restart instructions if it cannot confirm the installation. Development
`wbg updates` shows APT refresh and installation results separately and
suggests local recovery steps for a failed APT or pacman job.
Changing the automatic update setting in development setup now stops
before package changes if the Wobbegong APT rules, pacman service or
timer are customized or linked. Isolated installer checks kept local
policies intact and accepted the earlier installer defaults.
The development installer distinguishes an interrupted Debian or Ubuntu
transaction from an absent package. It stops before setup or repair and
points to `dpkg --audit`. It also rechecks failed installation attempts.
On isolated Debian 13.8, stopping after unpacking `0.1.4-2` over
`0.1.3-1` left Wobbegong in the Debian audit. The development installer
at `ed48026` reported the interruption without changing that state.
Configuring just the affected package cleared the audit. The same router
reopened with its original identity and configured limits.

Development tooling can [pause all stable Linux feeds](../packaging/wobbegong-secure-linux/RELEASE.md#pause-all-stable-linux-feeds).
Disposable Debian 13.8 APT and Manjaro pacman caches each went from a
signed offer to an empty listing and then to a higher signed revision.
Pacman also cleared its file listing. Both clients rejected bad signatures.
APT retained its previous index on failure. The pause requires a successful
refresh and leaves running and downloaded copies alone. No live feed changed.

The [system notice check](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-a-system-package-notice)
compares a signed notice with the exact installed package revision. In
isolated APT and pacman simulations it rejected a portable-only notice,
a different signer, tampering and expiry. A corrected offer warned a
login that missed the pause. Replaying an older signed offer did not
clear the warning. No package, privilege request or service change was
needed. This login’s development installer now rejects affected packages
during setup, repair and offline transfers. An isolated Manjaro pacman
transaction refused a withdrawn upgrade and a same-version repair while
accepting a corrected revision. Signed system notices are available
for manual checks. System update timers still depend on fresh feeds.
The development CLI checks the same saved restriction before recommending,
scheduling or requesting a restart. A disposable package and service fixture
recorded a withdrawal after scheduling. The CLI warned about the installed
revision, withheld immediate and delayed restarts and requested exactly
one restart for a newer revision. In Router Settings, a withdrawn package
could still be stopped and new limits saved. Neither starting it nor
restarting it after a save reached the service manager. A corrected
package and the separate user archive could both start. Development
APT and pacman [user services check before startup](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-before-a-service-starts).
In 16 isolated simulations using the rendered commands, router and
headless launches were skipped for withdrawals and malformed records.
Healthy and corrected revisions launched once. The installer refused
to report a skipped service as ready. Startup on Arch and Manjaro waits
up to 15 seconds for pacman. In an isolated check, releasing the lock
allowed a healthy revision and still blocked a withdrawn one. Scheduled
restarts left stopped services alone and reported a skipped start as a
failure for both roles. Real boot after a withdrawal,
missed notices and independent incident response remain open.

The public desktop menu and interactive installer in development use
the same [local activation check](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-before-a-service-starts)
before opening a vault. With the real CLI and simulated Debian and Manjaro
packages, all three menu actions stopped on a withdrawal or malformed
record. Healthy and corrected revisions reached the intended launch
command once. Older packages, portable copies and direct invocations
of `/usr/bin/wobbegong` stay outside this menu check.

Development [APT setup](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#updates)
requires a current or newer revision in the refreshed Wobbegong feed.
An isolated Debian 13 package database had Wobbegong installed and a
newer revision listed in another feed. Setup's scoped query rejected
the empty signed Wobbegong feed. Installer fixtures checked rollback
and withheld service activation after a missing or mismatched offer.
In isolated Manjaro, the previous setup command downgraded a staged
`0.1.4-2` installation to `0.1.3-1` from an older signed feed. The
development installer’s version constraint refused the downgrade,
accepted the forward upgrade and kept an equal revision. Setup checks
the installed revision before changing services or update preferences.

Development builds commit [vault migration and cleanup](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#if-the-vault-wont-open-after-an-update)
together. A forced failure at the final cleanup statement left both the
prior schema and queued data intact. In a separate Linux trial, a file
size limit prevented an update from growing a disposable v0.1.3 vault.
After the limit was lifted, the same account, contact and two messages
reopened. The original peer received a third message once and the upgraded
account reopened all three after another restart. This tests retrying a
failed migration. Recovery after a faulty migration has already committed,
direct-download withdrawal and reaching users who miss a notice remain
open under PROD-04.

### Platform decisions

Track additional targets separately under the [platform order](PLATFORM_SUPPORT.md).
A documented deferral keeps an unsupported target out of the release matrix.

- [x] PROD-06 Record readiness separately for signed iOS and macOS clients, each with installation, update and recovery results or explicit deferral.
- [x] PROD-07 Qualify a signed Windows build on native hardware or record the remaining blockers before claiming support.
- [ ] PROD-08 Decide Linux ARM64 and Home Assistant add-on support separately. For selected targets verify deployment, configuration, upgrades and vault preservation.
- [ ] PROD-09 Publish the supported platform matrix and remove the experimental label only after P-01 findings, remaining risks and the owner decision are recorded.

**Exit** — Independent evidence supports each production claim. A completed
checklist cannot authorize publication or substitute for owner approval.

## LATER | 9. Optional long-term projects

These steps are outside the v1.0 release requirements. Retain the separate
[compute](COMPUTE.md) and [economic](COOPERATIVE_CAPACITY.md) restrictions.
Design approval does not authorize real workloads, money or deployment.

- [x] LATER-01 Design optional replaceable hosting with encrypted migration, measured availability and independent subscriptions. Preserve free essential communication.

  The [optional hosting design](COOPERATIVE_CAPACITY.md#changing-an-optional-host)
  separates service approval, cancellation, migration, measured reads and
  host withdrawal. The local handoff check covered an acknowledged copy
  becoming unreachable and a successful read after restart. No provider,
  subscription or payment system is enabled.

- [x] LATER-02 Evaluate separate, explicitly enrolled computing with reviewed fixed workloads, synthetic inputs, bounded resources, independent verification and a local stop.

  The [compute evaluation](COMPUTE.md#evaluation-of-optional-computing)
  recommends keeping execution off. Four local controller checks passed.
  No approved runner, independent result check or measured process stop
  exists. This decision covers the evaluation only.

- [x] LATER-03 Evaluate optional service markets independently of messaging and storage reciprocity. Keep tokens, financial rewards and arbitrary workloads disabled.

  The [market evaluation](COOPERATIVE_CAPACITY.md#evaluation-of-optional-service-markets)
  recommends keeping the service separate and disabled. The messaging
  build has no market dependency. Service independence and shared resource
  enforcement remain unproven. This decision grants no activation authority.

- [x] LATER-04 Prototype low-power appliances, long outages and authorized alternative transports. Demonstrate delayed synchronization between isolated networks.

  The [offline Linux prototype](TRANSPORTS.md#small-offline-linux-appliance-prototype)
  used a quarter of a CPU and 256 MiB for two isolated endpoints. Selected
  DMs and a receipt survived restarts on simulated days five and six.
  Duplicate and expired imports were rejected. The prototype measures
  neither physical power consumption nor real-world uptime.

**Exit** — Evaluate each project separately. Wobbegong must remain usable
without any of these systems.

### Decision map

The 257 interview decisions set direction. Each row maps a group of decisions
to its delivery work. Approval alone never marks a task complete. Later decisions settle
contradictions with earlier proposals. Preserve the separate approvals
for publication, licensing changes, external workloads and financial systems.

| Decisions | Where to look | Default or constraint |
| --- | --- | --- |
| Q1–25 | DAY, REL, NET | Local identity, opt-in public profiles, trusted introductions and no mandatory central host. Offer balanced routing, stricter privacy or explicit direct connections. |
| Q26–52 | NODE, STORE | Basic communication remains free. Account for actual usage, limited mailboxes, independent replicas, sponsorship and separately funded grace. |
| Q53–66 | EXT, NODE, STORE | Carriers move ciphertext. Verify useful work independently and label small-network trust separately. |
| Q67–96 | DAY, MOB, COM | Users choose recovery or none. Keep business identities separate. Community authority never follows from hosting. |
| Q97–110 | STORE, COM, MEDIA | Distinguish local deletion, retraction, expiration, lost access and unavailable data. Keep consent and disclosure limits visible. |
| Q111–142 | DAY, MEDIA, EXT | Acquire eligible media once, prioritize authorized copies and original quality, and require consent for capture and external processing. |
| Q143–177 | COM, EXT | Select imports, permissions and layouts. Keep Discord private chats excluded. Minimize metadata, pressure on devices and unwanted notifications. |
| Q178–196 | REL, MOB, EXT, PROD | Prefer one install action, signed updates and reversible migrations. Qualify each supported platform independently. |
| Q197–230 | EXT, PROD, LATER | Open development, independent clients, no forced advertising or telemetry. Keep official release authority separate from network control. |
| Q231–248 | All phases | Fix working paths first. Use small commits, focused checks and owner-approved public releases. Block unsafe paths and keep unrelated work moving. |
| Q249–257 | Cross-cutting | Disclose bounded defaults and opt-outs. Protect device credentials. Allow sponsorship and small-network operation without making optional economics a prerequisite. |

### Engineering references

The v0.1.1 review ranks REL-01 through REL-05 as P0. The six P1 findings
map to NET-01, STORE-03, STORE-06, REL-06, NODE-07 and NET-03. The two P2
findings map to MEDIA-05 and REL-07. Count each finding only in its own step.

| First change | Start tracing here |
| --- | --- |
| Durable writes and bounded records | [Daemon service](../crates/wbg-daemon/src/service.rs), [relay directory](../crates/wbg-vault/src/relay_dht.rs), [mailbox](../crates/wbg-overlay/src/mailbox.rs) |
| Session authority and call lifecycle | [Browser control](../crates/wbg-daemon/src/ipc.rs), [calls and groups](../crates/wbg-daemon/src/spaces.rs) |
| Linux installation | [Package layout](../packaging/wobbegong-secure-linux/native_layout.py), [installer](../packaging/wobbegong-secure-linux/install-release.sh) |
| Transfers and repair | [Range playback](../crates/wbg-daemon/src/video.rs), [scheduled repair](../crates/wbg-daemon/src/media_repair.rs) |

The review identified these Holepunch design references. Check the relevant
licenses and adapt suitable behavior in Rust. Preserve current encryption and
storage unless a reviewed change is justified. The Keet mobile package
inventory suggests lifecycle patterns but cannot establish runtime guarantees.

| Area | Upstream revisions to study |
| --- | --- |
| Recovery and fallback | Hyperswarm `ab5d9368c`, `b0f3907a`, `9c6758b70` |
| Direct handoff and LAN failure | HyperDHT `120364a7a`, `400f2cbde` |
| Private enrollment and node statistics | Blind Pairing `d3d988c3c`, Hyperswarm Stats `67bdf2c93` |
| Priority ranges and cleanup | Hypercore `03c03cd45`, `10f89f336` |
| Android network selection | Bare mDNS Discovery `6034c8e9a` (experimental) |
