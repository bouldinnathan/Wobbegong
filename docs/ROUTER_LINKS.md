# Send direct messages through two Wobbegong routers

This guide covers the experimental Linux package **0.1.4-3** from
`100fcc32`. Update and restart both routers and both clients to use all
the commands below. Keep routers on a **trusted LAN or VPN only**.
Desktop clients can stay on their own routers. Only one router needs to
accept a connection from the other.

Suppose Alice runs the first router. Bob selects Alice’s router as his
upstream during setup and checks Alice’s fingerprint. Bob’s router opens the
connection to Alice’s, normally on TCP 19410. Bob can be behind NAT. He
doesn't need a port forward, a second upstream or another account.

1. Bob runs this on his router and shares the result with Alice through a
   channel they already trust.

   ```sh
   wbg router fingerprint
   ```

2. Alice runs these commands on her router as the user who installed it.
   She compares the fingerprint with Bob’s before answering **yes**.
   Pressing Enter skips a request.

   ```sh
   wbg router links
   wbg router approve
   wbg router links
   ```

3. Run `wbg router links` on both computers. Alice should see an **incoming**
   link marked **connected** and **approved**. Bob should see **outgoing**
   and **return forwarding available**. Exchange a DM in each direction.
   A delivery receipt confirms that the recipient received it. If Bob’s
   router goes offline, queued messages can retry when it reconnects.

## Keep router storage separate from chat

Open [Wobbegong Router Settings](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#choose-how-this-computer-helps)
to control automatic startup and new media copies on the router computer.

The installed Linux service uses its own state folder, normally
`~/.local/state/wobbegong-router`. The `wbgd --relay` command uses this
folder unless you specify `--data-dir`. Router mode ignores personal vault
selection and `WBG_DATA_DIR`.
Use the installer for boot startup and automatic upstream reconnection.
Running the manual command alone starts a local listener.

A router needs no chat account. It forwards encrypted messages, holds
bounded mailboxes for offline recipients and stores expiring directory
records. Encrypted media replicas use a separate quota. The [resource
limits](#resource-limits-and-remaining-risks) apply independently.
Chat clients no longer serve their vault's directory cache to other
nodes, even when unlocked.

Inspect the installed router and pause acceptance of new media copies
without interrupting DM forwarding.

```sh
wbg router status
wbg router storage usage
wbg router media relay-uploads pause
```

Run `wbg router media relay-uploads resume` to accept new copies again.
This setting survives restart. For a custom location, put
`--data-dir /path/to/router-state` before `router` in each command.

**Previously used a single folder for both?** Leave the files in place.
Open that folder as a client to access the existing chat vault. Set up
your router in a separate folder. It will have a new fingerprint, so
verify it with peers before reconnecting. No keys, queued mail, directory
records or replicas move automatically. Keep the old folder until you
have accounted for that data. The `profile-role` file prevents later
launches from switching the purpose of a folder.

## Link your own router

Linking is optional. It lets one unlocked account check uptime and pause
or resume new media uploads. The router can keep running without an account.
Linking does not award credit, copy messages, open another port or let
the account delete files, change routes or stop the service.

Use a private terminal on each machine. First connect to your router
from **Mesh** on the account computer. Verify and save the router key.
An automatically discovered router alone is ineligible. If you just
saved a discovered router, reconnect to it before linking.

**1. On the router**, run the following command as the user who installed it.

```sh
wbg router claim
```

Keep the private invitation to yourself. It lasts five minutes, ends on
restart and can be used once. Starting a new claim invalidates the previous
one. The ordinary invitation from `wbg router invite` only connects peers.

**2. On the account computer**, unlock the account, run the next command
and paste the private invitation at the hidden prompt. Type `yes` only if
you started this claim. Keep the eight digits and the router ID handy.

```sh
wbg nodes link
```

If this account runs in a headless service with a selected vault, use
`wbg --service-vault nodes link` and keep that option for account commands.
Use `--profile NAME` for a named account. A paired browser cannot link
or control routers.

**3. Back on the router**, enter the eight digits from your own account
when prompted. A mismatch cancels this attempt.

```sh
wbg router claim approve
```

**4. On the account computer**, run the status command shown by step 2.
You can also run `wbg nodes list` to find the saved ID. The list shows
the last confirmed state. Use `wbg nodes status ID` for a live check,
replacing `ID` with the complete value starting with `router-`.

### Pick a saved router by number

On the account computer, unlock the vault and run this in a private
terminal.

```sh
wbg nodes manage
```

Choose a row number, check the router ID and type one action. Pressing
Enter without a choice exits. Run the command again for another action.

| Action | What happens |
| --- | --- |
| `label` | Give the router a private name such as `Home NAS`. Use up to 40 letters, numbers, spaces, periods, hyphens, underscores or parentheses. |
| `status` | Contact this router to check approval, uptime and upload settings. |
| `report` | Ask this router for activity during an authorized sharing window. |
| `pause` or `resume` | Confirm a change to new media uploads. Message forwarding continues. A local pause or drain still applies. |

Listing routers and changing a name work offline. Names belong to this
account’s encrypted vault. Only the interactive manager displays them.
Scripts using `wbg nodes list` still receive IDs and states. Anyone using
the full host capability can access the labels while the vault is unlocked.
Names need not be unique, so verify the displayed ID before changing settings.

If you already know the ID, run `wbg nodes label ID`. At the label prompt
press Enter to keep the name or type `/clear` and confirm to remove it.
Forgetting or unlinking removes the name with the local control key.

### Revoke or change router access

Each link uses a separate control key in the encrypted account vault.
The router stores its public counterpart. The router checks a fresh
signed request for each operation. It never needs your account passphrase
or messaging keys. One account can keep up to 32 links, including pending
ones. Each router accepts one controller.

| Where | Command | Effect |
| --- | --- | --- |
| Account | `wbg nodes pause ID` | Pause new uploads. Existing uploads can finish. |
| Account | `wbg nodes resume ID` | Remove the account pause. A local pause or drain still applies. |
| Account | `wbg nodes unlink ID` | Revoke control on the connected router and remove the local key after confirmation. |
| Router | `wbg router claim status` | Check whether a claim is pending or approved. |
| Router | `wbg router claim cancel` | Cancel an unfinished claim. |
| Router | `wbg router unclaim` | Revoke a lost controller locally, even if that account is offline. |
| Account | `wbg nodes forget ID` | Delete only the saved local key, for example after cancellation or local revocation on the router. |

If a claim expires or fails, check the router first. Cancel any pending
claim and forget its local entry before starting again. If a linked router
is offline, a failed unlink leaves the local key in place. Retry when
connected or revoke directly on the router. Forgetting alone cannot
revoke a lost device. Revocation removes the account pause and preserves
the router identity, local settings, mail and hosted files.

## Change router limits

As the user who installed the router, run `wbg router settings` and
type `limits`. Press Enter to keep a value.
After saving, the menu offers to restart a running router.
For APT and pacman installations, starting or restarting here checks the
installed build and [saved withdrawals](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#check-a-system-package-notice).
If the check fails, your new limits stay saved and the running router
keeps its current limits. You can still stop it with `off`.

For scripts, `wbg router limits` prints the settings for the next start.
The managed router uses the owner-only file `router-limits.json` in its
state folder. With no saved settings it keeps an earlier media quota and
chooses each bandwidth allowance at startup. Run `wbg router limits suggested`
to preview today's recommendation without saving. Use `wbg router status`
to see the running rates under `router` and current capacity under
`media_storage`.

On Linux, a discharging system battery or a local link of 10 Mbps or less
sets each rate to 128 KiB/s. Uncertain power, ambiguous routes, unknown
link speed or a link below 100 Mbps normally gives 256 KiB/s. On external
power or a desktop, a link of 100 Mbps or more gets 512 KiB/s and a
gigabit link gets 1024 KiB/s. A local link can be much faster than your
internet service. No speed test runs and the router cannot see your data
plan. The rates stay fixed until restart. Use a lower manual limit or
turn off the router on a metered connection.

| Option | Default | What it controls |
| --- | --- | --- |
| `--media-mib` | 64 MiB | Encrypted media quota, at least 1 MiB. Mailboxes and directory records have separate limits. |
| `--local-reserve-mib` | 0 MiB | Part of that quota kept free from incoming copies. Choose any whole number from zero to the media quota. |
| `--retention-hours` | 24 hours | Lifetime of each new copy, at least one hour. Existing copies keep their expiry dates. |
| `--forward-kib-s` | 128–1024 KiB/s | Allowance for forwarding envelopes. Each link may use up to 75% of it. |
| `--serve-kib-s` | 128–1024 KiB/s | Shared by all clients reading hosted media, directory entries and queued mail. |

The Linux managed router checks the disk holding encrypted blocks before
accepting a new replica and before writing the complete copy. It leaves
256 MiB for the host and budgets twice the pending encrypted payload for
database writes. Other programs can still use that space. When free space
is insufficient or unknown, the router refuses new copies that cannot fit
and releases any failed reservation. It keeps existing copies readable.
Router Settings shows the reason locally. The sender sees a quota refusal.

The two rates are independent. A router can use both allowances at once.
Stored reads count the encrypted frame and its length prefix. One frame
can leave immediately. Further reads wait their turn across connections.
If the wait is too long, the router reports that it is busy. Unacknowledged
mail stays queued for a later connection. Discovery, connection setup,
keepalives and acknowledgments can still use the network.

Supply any subset of the options. Saving fixes all five values. Omitted
settings keep their saved values or the current suggestions.
This example reserves 16 MiB within a 128 MiB quota, keeps new copies for
two days and sets each allowance to 512 KiB/s.

```sh
wbg router limits --media-mib 128 --local-reserve-mib 16 --retention-hours 48 --forward-kib-s 512 --serve-kib-s 512
```

To save the fixed defaults, including 1024 KiB/s for each rate, run
`wbg router limits default`. Neither
saving nor resetting deletes data or restarts the service. To apply the
saved settings now, run the following command. It briefly interrupts
forwarding and starts the router if stopped. Skip it to keep the router off.

```sh
systemctl --user restart wobbegong-router.service
```

These settings apply to this router alone. They do not cap total disk use,
all traffic on your connection or usage across the network.

## Drain a router before stopping it

Open **Wobbegong Router Settings** on the router computer.
Choose `pause` to stop taking new media copies
while continuing to forward messages. Choose `drain` to stop accepting
new forwards, mailbox deposits, media uploads and directory registrations.
Existing uploads can finish. Recipients can still collect queued mail and
read hosted copies. To start a drain and check its progress from a terminal,
run these commands as the user who installed the router.

```sh
wbg router drain start
wbg router drain
```

Check again later with `wbg router drain` or choose `refresh` in Settings.
`drained` means the router saw no active forwards, pending uploads or
queued mail at that check. Mail can wait for a recipient to reconnect or
expire. An empty queue does not prove delivery or transfer to another router.
Hosted media is counted separately and stays available until expiry or
withdrawal. The router remains running.

A reader checking a complete hosted copy can see
**Router winding down** while the router drains. The warning travels
with the existing copy report. It sends no separate alert and grants
no permission to move or erase a file. Missing, partial and expired
copies carry no drain flag. A new check after cancellation clears the
warning. Older clients can still read the file and may show no warning.

Choose `off` to stop the service and disable automatic startup. Draining
survives restarts. To accept work again, start the service if needed and
choose `cancel` or run `wbg router drain cancel`. This restores the previous
media pause setting.

**Withdrawing copies is irreversible.** It may remove the last available
copy of a file. Confirm that someone else has a copy before proceeding.
While draining, wait for `pending_uploads` to reach zero. Only then use
`wbg router media withdraw --consent` to remove up to 32 hosted copies
from this router. Check `remaining_copies` before deciding whether to
repeat. Withdrawal leaves personal files, mail, directory records, router
identity and copies held elsewhere alone.

## Check whether the router is doing work

Run `wbg router doctor` as the managed router’s
Linux user. It reads local daemon, link and upload status and suggests
next steps. On the sending client, use `wbg doctor` for the selected
desktop vault or default headless vault. Use `wbg --service-vault doctor`
only if you explicitly selected a vault for the headless service.

These read-only reports use fixed messages without personal identifiers.
They can still reveal link state and pending delivery. They make no
external probes and cannot confirm inbound reachability or DM delivery.

If a nearby search misses a router, check **Nearby discovery** in
`wbg router doctor` or `wbg router settings`. In `wbg router status`,
`router.lan_replies` reports whether the local UDP socket is listening.
If UDP 19410 is busy or the socket fails, the router retries every 15
seconds. You can still enter the host and its TCP port, then verify the
fingerprint. For example, use `192.168.1.50` for the default TCP port or
`192.168.1.50:21122` for a custom port. Keep UDP 19410 on the LAN.

Nearby replies need a specific private IPv4 listen address. They pause
while draining and stay off when discovery is disabled or the router uses
a private directory or restricted mesh. Older daemons omit this field.

After a restore, check for **Mailbox recovery was incomplete at startup**.
The status field `router.mailbox_incomplete_queues_at_startup` counts queue
files where decoding stopped before the end, including the scan limit.
It only describes the current startup. It cannot detect missing files or
tell you how many messages were affected. Expiry and capacity evictions
have separate counters. Preserve the original backup, follow the
[restore check](LINUX_HOSTING.md#check-hosted-data-after-restoring-a-router)
and ask senders to check pending DMs before resending.

### Check for waiting mail without collecting it

For the optional Android development trial, run `wbg router settings` on the
installed Linux router and choose **mailbox**. Choose **checks** for a
yes/no notification or **copies** to also let a phone save sealed mail.
Choose **off** to stop both. Off is the default and leaves ordinary delivery
working. Each phone must opt in separately. Restart when prompted to apply
a change. This briefly pauses forwarding.

For an APT or pacman router on a trusted private test network, these
commands enable notifications and show the result.

```sh
wbg router mailbox checks
wbg updates restart router now
wbg router mailbox
```

Compare `saved` with `effective` to check whether a restart is pending.
If `configured` is false, startup flags control the mode. An older or
stopped daemon can report unknown status. A manual managed `wbgd` launch
can use `--allow-mailbox-checks`. Remove any conflicting startup flag
before restarting with a saved setting.

No extra port is needed. Do not forward this trial endpoint to the internet. Both the
listener and the observed source must be loopback, private IPv4 or IPv6
unique local addresses. A forwarding device can hide the true source.

The client library checks the pinned key before identifying the device.
The router checks the device's existing permission and answers once on
that connection. It learns the device key, IP address and timing. The
sealed response indicates only whether unexpired envelopes may be
waiting for this device. There is no count, sender or message text.
It opens no delivery tunnel, collects no mail and does not refresh
retention. Older routers, a refusal and an uncertain empty queue after
startup damage all mean **unavailable**.

An envelope can be a receipt or a retry. A positive result cannot prove
an unread message or durable storage. A negative result says nothing
about other routers or mail still on a sender's device. The
[Android development trial](../clients/wobbegong-android/README.md#try-mailbox-notifications)
can schedule checks with separate consent. Physical verification is pending.

### Let a phone save encrypted mail

For the Android development trial, run `wbg router mailbox copies` on a
running private managed router, then restart it as above. For a manual
launch, use `--allow-mailbox-copies` in place of `--allow-mailbox-checks`. The stronger
permission also supports notifications alone. It is off by default.
Keep TCP 19410 restricted to trusted peers. Start with the same private
listen address and approved upstream as before.

With [separate permission on the phone](../clients/wobbegong-android/README.md#open-saved-mail-without-the-router),
the router can return a copy of the first 32 whole sealed envelopes that
fit in 120 KiB. It checks the device's permission and applies the shared
serving limit. The request does not open a tunnel, acknowledge a batch,
extend its retention or grant contribution credit. A larger first envelope
can produce a notification without any copy. The original queue remains
available for ordinary collection.

### If messages only travel one way

First run `wbg doctor` on the sending computer. It
distinguishes **queued locally** from **waiting for a receipt**. If every
pending DM has already left the local queue, an old forwarding failure
no longer triggers a repair warning. Ask the recipient whether it arrived
before resending. A missing receipt can be a return-path problem.
After a router key changes, the new key needs its own forwarding result
even if the address stays the same.

Run this on **both** router computers.

```sh
wbg router doctor --dm
```

Compare the two reports. In the example above, Bob should see a connected
upstream and Alice should see local approval for an incoming router. The
check uses local observations only. It sends no test messages, contacts no
peers and changes no approvals. The output omits addresses, keys, paths,
names and counts. It can still reveal link state and whether mail is waiting.

| Finding | What to check |
| --- | --- |
| No upstream configured | Normal for the first router. The second router should point to the first. |
| No router link visible for a second hop | If both are standalone, check the second router’s upstream setting. Chat clients can connect to both routers without linking the routers to each other. |
| Configured upstream disconnected | On the second router, check the first router's address, TCP port and verified fingerprint. A saved address alone never proves a live connection. |
| Upstream tunnel connected | The second router has a live connection. Check the first router for return forwarding permission. |
| Incoming router needs approval | If you expected it, run `wbg router links` privately. Compare its fingerprint with the other operator over a trusted channel. Only then use `wbg router approve`. Leave unknown requests alone. |
| Cannot confirm incoming approvals | Check the original approval file, ownership and permissions. A restored file may differ from the running policy. Review both before restarting. |
| Private list expired, unverified or restricted | Ask the list publisher or administrator for help. Keep your private network rules in place. |

The ordinary `wbg router doctor` allows a standalone first router. With
`--dm`, a missing second hop or a draining router needs attention and
returns a nonzero exit status. An unrelated pending request need not
prevent an approved link from working. The DM check skips discovery and
media capacity warnings. A successful check cannot identify a particular
pair of routers or confirm delivery.

Forwarding activity covers the whole router since startup. Waiting mail can
survive a restart. Check [Pending messages](#if-a-message-is-still-pending)
on the sender’s device to tell a queued DM from a missing receipt.

Run `wbg router links` to ask a live
upstream about its return permissions. That command contacts connected
routers and displays addresses and fingerprints. Keep its output private.
A recipient receipt is still the way to confirm delivery.

Two homes can both use, for example, `192.168.1.10:19410` for different
Wobbegong routers. Older clients can show a working link yet leave an
invitation or DM pending in this case. Update both **clients** to
0.1.4-3 and verify the routers have distinct
keys and an approved link. Each client asks its own router for the
other key's existing session. It never tries the other home's private
address on your LAN. Keep the second router pointed at the first
router's reachable upstream address. No change to either LAN is needed.

The summary in `wbg router links` includes
connections already open the first time you check. It counts each connected
client or router once, even if connected in both directions. An active peer
had forwarding traffic in the last 60 seconds. A connected peer sending
only keepalives is idle.

Check when the router last accepted an authenticated connection and when
it last wrote data to a tunnel. A successful write does not confirm delivery
to a recipient. An incoming connection proves someone reached this router
over that path. Public internet reachability remains untested.

Uptime and reconnect attempts reset when the process restarts. The attempt
count covers existing tunnels reconnecting. Initial connections to a pinned
upstream and retries from a private list have separate status messages.

To see forwarding, mailbox and encrypted media activity, run this on the
router computer.

```sh
wbg router traffic
```

The first row covers this run. The remaining rows cover the last seven
UTC days, skipping days without activity. **Unclaimed** and **linked** describe whether
an account controlled the router when the totals were saved. A day can
have both rows. Use `wbg router traffic --json` for scripts.

| Count | Meaning |
| --- | --- |
| Accepted | Envelopes admitted to a writer queue or mailbox. |
| Forwarded | Successful writes of sealed envelopes, including retries. The byte total excludes framing and control traffic. |
| Mailbox writes | The portion of forwarded traffic sent from a mailbox. An interrupted batch can be written again. |
| Collected | Stored envelopes removed after a device acknowledged its mailbox batch on the current connection. Older clients may collect without a receipt. |
| Expired | Envelopes removed after a mailbox was idle too long. |
| Evicted | Envelopes removed to keep mailboxes within capacity. |
| Replicas committed | Complete encrypted copies written to this router and their total ciphertext bytes. A partial upload or a retry against an existing copy adds nothing. |
| Parts read | Encrypted parts read successfully for remote requests and their total ciphertext bytes. Reading the same part twice counts twice. Failed reads and availability checks add nothing. |

For example, a three-part file adds one replica once all parts are stored.
Reading just the last part twice adds two reads. A read can be for playback
or repair. It does not prove delivery. Older versions did not record media
activity, so their history contributes zero to the media totals. Use
`wbg router storage usage` to see current disk use, which changes as copies
expire or are withdrawn.

In JSON, `since_start` and each `daily` row include `replicas_stored`,
`replica_bytes_stored`, `replica_chunks_read` and `replica_bytes_read`.

The counts overlap. For example, a queued envelope can count once as
accepted, twice as forwarded after a retry, and once as collected. A
mailbox receipt cannot prove that a person read or even decrypted a DM.
On the sender, **Network diagnostics → Receipts for sent DMs** shows
confirmed deliveries and the subset read. These totals include retained
outgoing DMs with receipt keys across all routes, excluding deleted DMs.

The router records aggregate activity approximately once a minute, when
you check traffic, when the ownership state changes and on clean shutdown.
A crash can lose the last interval. Day boundaries follow the host clock.
The history stays on this router. It contains no account, message or peer
identifiers and grants no credit.

### Share one hour of router activity

Sharing is off by default. The two computers need an
[approved link](#link-your-own-router).

1. **On the router**, run `wbg router traffic share` in a private terminal
   and type `yes`. Counters start at zero for the currently approved account.
   Check the time left with `wbg router traffic` or read
   `sharing_seconds_left` from `wbg router traffic --json`.
2. **On the account computer**, unlock the account and connect to the
   router with its verified key pinned. If you have one saved router,
   run this for a plain-language report.

   ```sh
   wbg nodes report
   ```

   With multiple links, including pending ones, run `wbg nodes list`,
   then `wbg nodes report ID` using the full ID of one router. If the
   report is unavailable, check that sharing is active and the link is
   connected.
3. **On the router**, run `wbg router traffic stop-sharing` to end early.
   Restarting the router or unlinking also clears the window. A second
   `share` request is refused while sharing is active.

Each request shows a snapshot of the current sharing window. The
report shows time elapsed and remaining, envelopes forwarded and
collected, copies stored and parts read. Counts overlap and can include
retries. These figures cannot verify delivery, capacity or credit.

For scripts, `wbg nodes traffic ID` returns JSON with `id`, `state` (`linked`), `elapsed_seconds` and
`verified_for_credit` (`false`). Under `traffic`, it reports `forwarded`,
`forwarded_bytes`, `mailbox_collected`, `replicas_stored`,
`replica_bytes_stored`, `replica_chunks_read` and `replica_bytes_read`.
These are router-wide totals since sharing began. Repeated checks can reveal
when activity occurred, and the account can keep the results.

### Verify a file on one linked router

Use a private terminal on the unlocked account
computer during an active sharing window. Choose the full router ID from
`wbg nodes list`, the DM message ID and the attachment number starting at
zero. For example, use `0` for the first attachment.

```sh
wbg nodes report ID --verify-copy MESSAGE_ID ATTACHMENT_INDEX --consent
```

This downloads the entire encrypted file from that router for verification.
The client won't keep the file or try a different router or local copy.
The router sees ordinary file reads. The message ID and attachment index
stay on the account computer. The report shows verified bytes and elapsed
time separately from traffic totals, which include these reads. Success
proves the router returned this particular file at that moment. It earns
no credit and says nothing about its other files or future availability.

If sharing stops during a check, the account discards the result. Reads
already sent can finish. A large file or slow connection may time out
before verification finishes. Start a new check only if you want to
transfer the file again.

## If a message is still pending

Open **Mesh → Network diagnostics** on the sending client. A queued DM
is waiting on this device. A DM waiting for confirmation may already have
arrived. Ask the recipient whether they saw it before resending. Pending
messages retry automatically. A forwarding check only describes a path.

After restarting the client, unlock the vault and let it connect
to a trusted router. Either step can happen first. When both are ready,
the client gives locally queued DMs and pending delivery and read receipts
an early retry. Messages already forwarded or stored remotely keep their
normal wait for a receipt. Existing blocks and routing restrictions apply.

| What you see | Next step |
| --- | --- |
| Awaiting approval | Alice compares Bob’s fingerprint and approves the incoming router. |
| Update the incoming router | Bob updates and restarts his router, then verifies the saved upstream. |
| Update the upstream router | Alice updates and restarts her router. Keep the existing pins. |
| Return check timed out | Check the upstream service and its port, then run `wbg router links` again. |
| Strict routing held a DM | Both ends had only the same eligible router for that send. Choose a different trusted router for one end and have the operators check the link and its return approval. |
| No permitted route | Check both links, network mode and approvals. Leave strict mode enabled if you require two routers. |

**Pending messages**, **Network diagnostics** and
`wbg doctor` can identify a send held by the two-router rule. One local
connection is enough when the other person uses a different router and
the two routers can forward to each other. Connecting twice to the same
router cannot provide that separation. The diagnostic records when a
hold occurred, without naming a contact. Other conversations may still
have working routes. Waiting for a receipt alone
doesn't trigger the warning. Locking the vault clears this history.

Bob can use a hostname and a different port to reach Alice’s router while
Alice uses its local address. Forwarding uses the live connection to the
verified router. A changed key needs a separate identity check.

Entering a new host such as `router.example` uses
TCP 19410. A router invitation with a key and no port uses the same
default. For any other port, include it explicitly, as in
`router.example:8080` or `[2001:db8::5]:8080`. The editable **Home relay**
field keeps that port when you reopen Mesh, even when the account label
omits it. A failed Home selection leaves the previous choice in place
and does not trigger a separate peer connection.

### Add a backup without switching routers

Unlock the client and open **Mesh →
Connect another router**. Enter the host and confirm its fingerprint, or
paste the operator’s verified invitation. Wobbegong keeps the working
primary and adds the new router after the existing saved choices. If
there is no working primary, an available router takes that role.
The **Home relay** setting stays the same.

**Use two independent routers in the v0.1.9 preview**

1. On **both desktops**, connect to the same two trusted Wobbegong
   routers. Each person can use the address that works from their own
   network. Compare fingerprints with the operators.
2. Open **Mesh → Network diagnostics** on each desktop. Check for two
   connected routers. Verify the contact's safety code with each other.
3. Send a DM. If one router drops it, leave the message pending. The
   client retries through the other shared router. **Delivered** means
   the recipient's device confirmed it. An offline copy can wait on both
   routers until the recipient reconnects.

In default mode the routers need no link to each other for this setup.
Strict mode still needs a permitted path through at least two routers.
A file uses separate storage. To play a shared video, both people need
access to a router holding the encrypted file, or their own saved copy.

To do this from a private terminal on the client, run the command below.
Enter a hostname or IP address at the prompt. Add the port if it differs
from TCP 19410. For a service with an explicitly selected vault, put
`--service-vault` before `peers`.

```sh
printf 'Backup Wobbegong router: ' && IFS= read -r router && [ -n "$router" ] && wbg peers add-relay "$router"
```

**Make primary** changes your return route for this run. Selecting a
different **Home relay** or using `wbg peers connect HOST --relay` can
also switch the route. If the new router has no link to your contact’s
router, a message can arrive but its delivery receipt can get stuck.
Choose **Make primary** on the previous working router and check
**Pending messages**. Allow time for retries before sending another
copy. Ask both operators to check `wbg router links` before switching
again. Adding a backup does not link the two routers to each other.

## Change a client’s trust in a router

Unlock your client and open **Mesh**. These
controls apply to this profile. They do not change the operator’s settings.

| Action | What happens |
| --- | --- |
| Disconnect | Close the connection and pause this key at every address until you choose Resume or restart Wobbegong. |
| Remove saved entry | Forget the approval. An existing connection can stay open. A separately approved list can recommend the router again. |
| Block key | Close connections and deny this key across addresses and restarts, even if it is still saved. |
| Resume or Unblock | Allow normal attempts again. Neither action creates trust. Use Reconnect saved relay if needed. |
| Review key replacement | Check the saved and new fingerprints with the operator over a separate trusted channel. Cancel if either differs. |

Ordinary connections stop on a mismatched key. **Replace saved key** checks
the new key again at the saved address. A failed check leaves the old
approval and queued messages in place. You cannot replace a key imposed
by a launch option here. A private group can still deny the new identity.

For a headless client, run `wbg status` and find the exact entry under
`relay_connections`. Use `wbg peers disconnect 'HOST:PORT#KEY'` for a live
entry. Substitute `resume`, `forget`, `block` or `unblock` for the action
you want. Use the entry in `disconnected_specs` or `blocked_specs` to undo
a decision. For an audited key change, run
`wbg peers replace 'HOST:PORT#OLD_KEY'` in a terminal. Press Enter to cancel.

Blocks apply to known identities. A host with no known key can receive a
handshake before it is identified. A block cannot identify anonymous
traffic or prevent the same operator from creating another key. Use
[managed membership](PRIVATE_ROUTER_DIRECTORY.md#run-a-managed-group-pilot)
if only preapproved identities should participate.

## Limit requests to your account

Run `wbg requests` on the unlocked client to see
your request limits and blocked senders. By default, the client accepts
up to 10 unsolicited requests in a rolling hour and 50 in a rolling day.
The limits cover first contacts and pending invitations to new Spaces.
They leave existing conversations, membership updates and invitation codes
you paste alone. [Pending Space invitations](PRIVACY.md#before-joining-a-space)
stay separate from active membership until you accept the rules.

Use `wbg requests limits 0 0` to stop unsolicited requests or
`wbg requests limits 10 50` to restore the defaults. A sender block also
declines new personal invitations from that account. The client keeps
these decisions in the local vault. Routers apply separate traffic limits
without keeping a public registry of senders. See the
[account controls](../crates/wbg-daemon/README.md#limit-incoming-requests).

## Withdraw approval

The approval is specific to the router address and identity. It survives a
restart. If the address or key changes, verify the new fingerprint with Bob,
revoke the old approval and approve the new connection. To withdraw approval
even when Bob is offline, run this on Alice’s router.

```sh
wbg router revoke
```

This stops forwarding back over the incoming router link. It does not ban
the other operator, remove their upstream setting or close unrelated client
connections. A missing entry can mean the other router is offline, has an
older build or has not selected this router as its pinned upstream. Check
`systemctl --user status wobbegong-router.service` on each host. Leave the
browser control port on loopback.

For a custom installation, put `--data-dir /path/to/router-state` before
`router` in each command. For unattended administration, `approve` and
`revoke` accept an exact, independently verified `SHA256:…` fingerprint.

## Public exposure review

**Keep routers on trusted LANs and VPNs.**
Linux 0.1.4-3 has limits for individual resources. It has not been
qualified for unrestricted internet traffic. Leave automatic public
recommendations off. Operators control their own firewall, VPN access
and port forwarding. The December 20, 2026 review made no network changes.

### What is reachable

| Listener | Intended access | Operator action |
| --- | --- | --- |
| Router TCP 19410, or the chosen TCP port | Trusted clients and routers | Restrict the source networks. Enter accepts this computer's private address. Avoid wildcard binds on multi-interface hosts. |
| Nearby discovery UDP 19410 | Local IPv4 discovery | Keep it local. An enabled responder can hear broadcasts on other interfaces. Use `--no-relay-discovery` when starting the daemon to suppress replies. |
| Headless browser TCP 28421 by default, desktop gateway and daemon IPC | Loopback only | Never publish these ports. Access the browser through a private tunnel. |

The [installer](../packaging/wobbegong-secure-linux/install-release.sh)
leaves firewall rules unchanged. A private listen address can still be
reachable through a NAT rule or routed VPN. Review IPv6 rules separately.
A helper that opens an outbound link needs no incoming port forward.

### What an operator can observe

Operators see adjacent IPs, connection times, padded sizes and traffic
direction. Mailbox destinations and directory writer keys can be linked
across sessions. LAN discovery exposes service presence and the router's
TCP port. Ordinary routers can share up to 16 known router addresses and
public keys in a directory reply. An approved return path allows a live
router session to carry traffic back. It does not regulate who can submit
on a separate connection. Ordinary profiles accept anonymous submissions.
Message text and receipt proofs stay sealed in transit.

[Restricted profiles](PRIVATE_ROUTER_DIRECTORY.md#restrict-a-profile-to-specific-routers-and-devices)
disable gossip and LAN discovery and authenticate individual submissions.
They expose a stable device identity to the first router. A signed
recommendation list by itself controls selection only.

### Resource limits and remaining risks

| Resource | Configured limit | What remains |
| --- | --- | --- |
| [Inbound transport](../crates/wbg-overlay/src/node.rs) | 256 connections, 64 per non-loopback IP, 500 frames per second per inbound stream, 64 forwarding jobs | Many users behind one NAT can share an IP limit. These limits cannot ensure fairness. |
| [Forwarding](../crates/wbg-daemon/src/service.rs) | Linux managed routers choose [startup rates](#change-router-limits). Plain relays default to 1 MiB/s per daemon and 768 KiB/s per link for forwarding, plus 1 MiB/s for hosted reads. | Control traffic is separate. Older plain `--relay` builds may have no default byte budget. |
| [Mailbox](../crates/wbg-overlay/src/mailbox.rs) | 64 MiB, 1,024 destinations, 512 frames each, expiration after 30 idle days | Busy mailboxes can retain older frames. Eviction can precede delivery. |
| [Directory](../crates/wbg-vault/src/relay_dht.rs) | 64 MiB and 16,384 rows total, 4 MiB and 1,024 rows per writer | A new writer key is a new identity. Database and filesystem overhead are extra. |
| [Packaged service](../packaging/wobbegong-secure-linux/public-router.service.in) | 256 MiB memory and 25% of one CPU. [Media defaults](#change-router-limits) are 64 MiB and 24-hour retention for new replicas. | Separate [upload staging](../crates/wbg-daemon/src/replicas.rs) allows 32 uploads or 64 MiB. These limits do not cap total disk use. |

A short Linux trial at `2e9f2e2` ran one managed router and two clients
in an isolated network. All processes shared a transient systemd unit
limited to 256 MiB and 25% of one CPU. The router allowed 256 KiB/s each
for forwarding and hosted reads. After an encrypted cold restore, the
recipient collected one pending DM and verified a three-part attachment
with the sender offline. The original sender then received the receipt.

In the next 24 seconds, the clients completed 24 full reads of that
131,089-byte file and exchanged 12 DMs in alternating directions. Median
time through delivery confirmation was 69 ms. The slowest was 109 ms.
Median read time was about two seconds. The restored router peaked at
19,564 KiB resident memory. Its state files totaled 266,407 logical bytes
before and after the read interval. The trial used memory-backed storage,
one machine and a small fixed workload. These measurements cannot predict
disk growth or performance with independent users.

Before admitting public operators, measure memory, disk growth, bandwidth
sharing and recovery under sustained load. Confirm service limits on
the actual host, agree who handles abuse reports and verify emergency
withdrawal of a listed router. Verify independent operator identities,
list expiry, key rotation and replacement before publishing any defaults.
An independent security review remains open. A successful private DM
trial cannot establish capacity for an internet-facing service.

### Stop a router and check shutdown

If exposure is suspected, remove the relevant NAT or firewall allowances
and stop the service as its installing user. The following commands leave
the router disabled and preserve its identity and queued data.

```sh
systemctl --user disable --now wobbegong-router.service
systemctl --user show wobbegong-router.service -p ActiveState -p UnitFileState
ss -lntu 'sport = :19410'
```

Expect `ActiveState=inactive`, `UnitFileState=disabled` and no router
listener. Check the selected port too if it differs. Identify any other
process using that port before acting. Verify the service stays down after
login or reboot. For a manually launched daemon, stop that process and its
supervisor separately. A service stopped only by killing the process can
restart automatically. Revoking a return link alone leaves the listener up.

Withdraw affected invitations and directory entries. Tell peers to
remove stale pins and compare the replacement fingerprint over a trusted
channel before reconnecting. Preserve evidence privately. Follow the
[security reporting procedure](../SECURITY.md) without sharing vaults,
private keys, tokens, logs with addresses or message contents.
