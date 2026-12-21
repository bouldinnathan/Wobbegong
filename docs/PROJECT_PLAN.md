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
| MOB-02 MOB-04 MOB-05 MOB-08 MEDIA-03 | Owner | Connect a real GrapheneOS phone | Connect the test phone by USB or wireless debugging and approve ADB on the phone. Tell me when it appears as an authorized device. Physical checks include reboot, Wi-Fi to cellular handoff, discovery, battery and thermal limits, video formats and hardware decoding. |
| MOB-01 MOB-03 MEDIA-13 | Owner | Provide an Android test VM or handset | Start a disposable Android or GrapheneOS guest with ADB access and a graphical session, or use the connected phone. This lets me exercise the file picker, notification permissions and update flow. A VM cannot establish physical power or radio behavior. |
| MOB-01 | Owner | Select the Android trial signer | Identify the authorized signing environment and the previous signed APK if one exists. Keep the keystore and passwords there. A test device alone cannot authorize a signed release. |
| DAY-01 MEDIA-06 | Owner | Two Linux desktops with real screens | Make two Linux test computers available for menu launch, vault reopening and screen capture permission loss. A graphical Ubuntu VM can separately help with Firefox Snap pairing. |
| NET-07 STORE-13 BETA-03 | Owner | Independent router operators | Arrange willing operators for a private trial across separate storage and power supplies. Include an independent host for setup, backup and upgrade checks. Public recommendations still require the exposure review and load results. |
| NODE-10 PROD-08 | Owner | Home Assistant and NAS test hosts | Provide a disposable x86-64 Home Assistant OS VM with Supervisor and a test NAS for installation and upgrade checks. State which of Home Assistant and Linux ARM64 should be qualified for release. |
| PROD-01 PROD-05 | Owner | Independent review and incident owners | Identify the independent security reviewers and who will own signing, security reports and incident response before production. |
| DAY-06 | Engineering | Browser account device recovery | Integrate device-bound enrollment with the regular client. A fresh browser can recover access on the original host, but the native Linux recovery tools use a separate profile. |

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
| DAILY | Daily usability | DAY-01 DAY-09 DAY-02 DAY-03 REL-05 DAY-04 REL-06 NET-11 DAY-05 DAY-06 REL-03 |
| RELEASE | Linux release v0.1.2 | DAY-01 DAY-02 DAY-03 REL-05 DAY-04 REL-06 NET-11 DAY-05 DAY-06 REL-03 REL-01 REL-02 REL-04 REL-09 REL-17 NET-02 NET-08 DAY-07 DAY-08 MEDIA-06 REL-16 REL-19 |
| NETWORK | Networking | ROUTING NET |
| MOBILE | GrapheneOS and mobile | MOB |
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

Start with the physical GrapheneOS handset and a known Linux router. Deliver
a signed messaging build before broad Android work. This can proceed while
NET is active. Neither automatic public discovery nor a storage market is
needed for the phone trial.

The development [Android foreground trial](../clients/wobbegong-android/README.md#connect-a-phone-to-a-known-linux-router)
can opt into a pinned router after a restart. The daemon test used a second
loopback address and two separate accounts. Signing, physical device testing,
desktop enrollment and background delivery remain open.

- [ ] MOB-01 Ship a signed Google-independent APK with version detection, an authenticated update path and failed-update recovery.
- [ ] MOB-02 Enroll a real GrapheneOS device by QR code. Confirm both devices, recover selected history and revoke a lost device.
- [ ] MOB-07 Sync contacts and authorized conversations with the desktop. Send and receive with the desktop switched off and recover missed messages exactly once.
- [ ] MOB-03 Separate the UI, engine and notifications. Maintain authorized background calls and messages while the UI sleeps without requiring Google services.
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
vault. Account key rotation and lost-device revocation across independent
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
