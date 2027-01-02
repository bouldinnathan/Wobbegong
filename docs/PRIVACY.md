# Privacy

Wobbegong's privacy target is to minimize what each role can learn, keep native
conversation content encrypted before it reaches non-endpoint infrastructure,
and make every deliberate disclosure visible and scoped. Encryption is not
anonymity: IP addresses, account identifiers, timing, traffic volume, packet
size, service relationships, and endpoint behavior can still be identifying.

<a id="development-build"></a>

## Desktop privacy

- **Linux v0.1.8 updates.** On recognized packages and stable portable installs,
  the desktop checks for a signed update once after the first unlock per
  launch unless you chose **Open offline**. GitHub sees the request's IP
  address and timing. **Yes** opens the Wobbegong-only updater or manual
  instructions. **No** dismisses the prompt for this launch. Neither
  choice changes scheduled updates.
  A manually paired browser cannot start an installation on the host.
- **Linux v0.1.9 development builds.** In [Ask first](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#development-update-modes)
  and **Automatic**, the local desktop checks GitHub when due after unlock
  and every 15 minutes while visible. The browser can store the check time,
  its preference and the dismissed version for this site. **Manual**
  skips recurring checks. A separate system timer in **Automatic** contacts
  the package repository and installs Wobbegong updates every quarter hour,
  even when the desktop is closed or opened offline. Distribution services
  can see the computer’s IP address and request timing. Choosing **Open
  offline** skips the desktop checks only. Normal installation or upgrade
  enables Automatic for existing managed installations, including computers
  that previously selected Manual or Ask first. You can change the setting
  again after the upgrade. The package asks each running systemd user
  session to restart its own replaced apps. The local restart job uses
  process information to preserve launch options and display settings.
  It locks the vault and drops browser sessions. The app never saves or
  replays a passphrase to unlock after an update.
- **Android Trial updates.** This version turns on checks by default, even
  after an earlier Manual choice. While the app is open on an unmetered
  connection, it checks GitHub every 15 minutes. GitHub sees the IP address
  and timing. A check can download up to 128 MiB to verify the APK.
  Android asks before installation. Choose Manual to stop checks. Test
  and Lab APKs do not use this channel.
- **DM calls.** Choosing **Voice call** or **Answer** requests microphone
  access in standard voice mode. Camera and screen sharing each require
  separate actions. **Mute** stops microphone capture. Reconnecting leaves
  the microphone muted.
- **Watch Together.** Each viewer chooses a [video source](MEDIA.md#hosted-media-provider-adapters).
  Sync shares the link identifier, playback timing and controls. Opening a
  local copy keeps the file on your device. Loading the YouTube player or
  fetching a copy sends a request from your device to YouTube.

<a id="what-linux-v013-ships"></a>
<a id="what-linux-v014-ships"></a>

<a id="what-linux-v015-ships"></a>
<a id="what-linux-v016-ships"></a>
<a id="what-linux-v017-ships"></a>

## What Linux v0.1.8 ships

The [experimental Linux release](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.8)
uses revision `0.1.8-1` from [`db497d13d091`](https://github.com/bouldinnathan/Wobbegong/commit/db497d13d0910f08d5100a5a847650f74cc408ef)
for signed native packages and the portable desktop. Use a trusted LAN or
VPN and non-sensitive conversations.

| Area | Behavior and limits |
| --- | --- |
| Browser access | Pairing uses a one-use ticket or code, an HTTP-only cookie and a second credential scoped to the tab's origin. Session storage must be available. A fresh tab may require pairing again. Keep the UI on loopback. |
| [Linked devices](#linked-device-preview) | An optional link gives a fresh profile its own device key. Contacts, text history and inbox access require separate choices. Keep the original vault for recovery. |
| Routing | Desktop and headless clients reconnect to approved routers after unlock. Automatic mode can look for nearby routers on UDP 19410. A host without a port uses TCP 19410. Check the first fingerprint independently. Routers see peer addresses, timing and traffic sizes. Keep listeners on trusted networks. |
| Contact verification | Compare safety codes separately. The default lets you send to unverified contacts with a warning. Requiring verified contacts blocks new outgoing DMs, attachments and calls to unverified contacts. Changing this setting does not recall a message already submitted. Sharing a camera in a DM requires mutual verification. |
| Delivery | **Stored remotely** means a router reported saving encrypted mail. Only a recipient receipt confirms delivery. The router can evict old frames at 512 per destination, 1,024 destinations or 64 MiB overall. After 30 days without an enqueue to a destination, the entire idle queue expires. A busy queue has no individual 30-day deadline. |
| Directory | A relay limits descriptors and signed values to 16,384 rows and 64 MiB of encoded payload, with 1,024 rows and 4 MiB per owner or writer key. Empty registrations last one hour. New signed writes renew a 30-day lease. Identical retries do not renew it. Existing entries get 30 days on migration. Database overhead is separate. |
| Disk use | The client defaults to 256 MiB of encrypted attachment blocks. The managed router defaults to 64 MiB of blocks with 24-hour retention for new copies. Text, directory data, mailboxes, temporary files and database overhead use additional space. Removing a local copy leaves independently stored copies intact. |
| Playback and repair | Uploaded videos can fetch three requested parts at once through a browser service worker. If a read stalls, a second permitted router can see the same opaque handle and part number. Cancelling a request cannot erase what a router already saw. Playback can buffer data locally. Saving a full offline copy is optional. Repair uses an available source and a chosen connected relay. A scheduled repair cannot recreate the last lost copy. |
| Queued saves | Choosing **Queue offline save** lets encrypted parts persist on this device through a lock or restart. The encrypted vault holds the message reference and progress. Unlocking resumes requests for missing parts. Cancelling removes unfinished parts for that job. Completed copies require separate removal. |
| Local deletion | [DM timers](#local-dm-timers) start off. When enabled, they can delete unread and unsent messages from this vault across paired browsers. Copies on other devices, routers or backups may remain. |
| Recovery | Restart locks the vault. Keep the original vault files and passphrase. A stopped-vault snapshot can be checked, but the app has no snapshot restore command or operator password reset. |
| Updates | In addition to the [startup check](#desktop-privacy), **Settings → Update → Check for updates** requests a signed status check. Automatic mode installs updates without a prompt. Signed update restrictions can persist in the Linux user's installer state outside the chat vault. A portable installation can also leave browser data on the host. |

See the [media guide](MEDIA.md) and [Linux instructions](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md).
The Android trial is internal. There is no public APK. The longer-term
[privacy principles](#privacy-principles) describe the project’s goals.

<a id="preview-privacy-in-development-builds"></a>

## Preview privacy

On Linux, open **Settings → Privacy → Preview privacy**.
Choose a level and select **Save and apply**. The level
controls message previews independently of the Simple or Advanced view.
No website starts approved.

| Level | What can load when you view a chat |
| --- | --- |
| **High** (default) | Included link cards, local previews and small images or GIFs from authorized Wobbegong copies. Each website request needs a click. |
| **Medium** | The same previews as High. A missing website preview can also load automatically if you allowed that HTTPS site in this chat. |
| **Low** | The same previews as Medium. You can also allow a site across accepted chats, including future chats. |
| **Paranoid** | Text and filenames stay visible. Each preview needs a click, including cards sent with the message and images already on this device. |
| **Custom** | Choose a starting level, then set individual rules for the device, Wobbegong, outside sites, activity and alerts. |

Automatic requests to other Wobbegong nodes are limited to visible
JPEG, PNG, WebP and GIF attachments up to 256 KiB each. The client checks
this device first. A router may learn which encrypted object you request
and when. An offline launch and the Android trial use only local copies
for automatic attachment previews. Video playback and offline saving
have separate controls.

**Allow in this chat** and **Allow across accepted chats** let a sender
trigger a request to the approved site by posting an eligible link.
The site sees the requested path and query, the Wobbegong host's IP
address and the time of the request. A unique URL can identify the
viewer. The preview fetcher skips redirects. Opening a link in your
browser is a separate action and the browser can follow redirects.
YouTube playback, Wikimedia and Openverse searches and
imports still require a click.

**Saved in the encrypted vault.** The level and Custom choices, including
typing, read receipts and alert style, follow this vault across restarts
and port changes. Browsers paired to the same local vault share them.
A linked device with its own vault has its own settings.

**Saved in this browser.** The website list belongs to one vault at one
browser address and port. Anyone with access to the browser profile may
see those site names. A stricter level can leave an approval inactive.
Switching back to Low or Medium from any paired browser can reactivate
eligible approvals in other browsers. Choose **Revoke** and save in each
browser where you want to remove a permission.

The usual Linux desktop tries `127.0.0.1:18420` and can switch ports if
it is busy. The portable launcher, separate-account launcher and Android
trial use an automatic port. A new port or browser profile can have a
different list of approvals and blocks. Private windows may lose the
list when closed. Browser settings codes omit these privacy choices.

## Linked-device preview

Use disposable accounts. A paired browser uses the host's vault and
device ID. To [link a separate profile](../clients/wobbegong-secure/README.md#link-a-second-device-in-the-app-preview),
give it its own passphrase. Compare the full device ID on both screens
before approving it and confirm the original account ID on the new device.
Keep setup codes private. A copied vault reuses a device identity and
prevents separate revocation.

Linking alone copies no chats. You can share names and account IDs,
[copy selected recent texts](../clients/wobbegong-secure/README.md#copy-selected-text-history)
or authorize ongoing history updates for an eligible verified conversation.
Recent copies include timestamps and direction. They exclude attachments,
embeds and expiring messages. Saved texts remain readable offline and can
miss later edits or deletions. History alone grants no permission to send.

To [receive and reply while the original is off](../clients/wobbegong-secure/README.md#receive-ordinary-texts-while-the-desktop-is-off),
use the Linux desktop launcher and a pinned router at `127.0.0.1`.
This limit applies to live linked traffic in the public build. The
original device and the verified contact must approve each inbox within
15 minutes. Access lasts 15 minutes by default, or up to 24 hours and
15 minutes from the request. It never renews automatically. Sending a
copy of linked replies to another approved device requires separate
consent. The router sees connection addresses and timing.

If you lose a device, [revoke its link](../clients/wobbegong-secure/README.md#revoke-a-device-link)
on the original and check which contacts still need the signed notice.
A contact that misses the notice can keep sending to that inbox until
expiry. An offline device can still show saved messages. Revocation
cannot remotely erase copies, exports or older backups.

## Discovery and router links

With automatic discovery enabled, an unlocked client with no configured
routers can ask the local network for nearby routers. Other devices may see
its local IP, timing and use of Wobbegong. Managed private IPv4 routers
can answer on UDP 19410 with a TCP port. A response never approves a key.
The client requires explicit approval or a separately authenticated
[private list](PRIVATE_ROUTER_DIRECTORY.md). No public list is installed.
Use **Only routers I choose** to prevent discovery or **Offline** to
disable mesh access after restarting. Strict mode prevents a single-router
fallback for outgoing routed messages. It does not anonymize directory
requests, incoming connections, downloads or external content.

When operators [approve a return path](ROUTER_LINKS.md), the upstream
router stores the downstream router's address and public identity locally.
They can forward sealed traffic over the existing connection. Each router
can observe its neighbors, traffic timing and sizes. The approval does
not give either router authority to open a connection to the other's clients.

Verified contacts on different routers can receive an encrypted, signed
route announcement through that path. The receiving client checks the
contact identity, increasing sequence and expiry. New announcements last
24 hours and are renewed while connected. Older directory records still
use the original signature and sequence checks. No public router list
or shared contact directory is required.

## Offline DM storage

A sender can request confirmation that the destination router saved an
encrypted message to disk. A fresh ticket ties the reply to one attempt.
The reply follows the submitting connection. It carries no message text,
account name or callback address. Each reply carries a random value that
only the sender can check against its request. A forwarding router can
correlate request and reply timings. A sender who already knows the
route may infer when a device is offline.

“Stored remotely” records the router's report at that moment. A dishonest
router could lie, and a saved copy can expire or be evicted. Older routers,
fragmented transfers and memory-only mailboxes may provide no confirmation.
The sender keeps retrying until the recipient confirms delivery. Only an
authenticated receipt from the recipient can mark a message delivered or read.

A new DM stays unread while an app dialog covers the chat, the tab is
hidden, a different chat is open or the phone's conversation pane is
closed. If you scroll up, messages below the screen stay unread until
they come into view. By default, the app marks a DM read and sends a
receipt when part of its message card is visible. This records what the
app displayed. It cannot tell whether someone read the words.

In the [preview privacy settings](#preview-privacy), select
**Custom → Activity and alerts** and set **Share DM read receipts** to
**Never**. Choose **Save and apply** before opening the DM. Unread counts
still clear and the sender still gets delivery confirmation. This vault
remembers which messages it first marked read privately. Turning sharing
back on leaves those reads private. A receipt already queued can still
arrive. A separate device can still share its own read.

Typing indicators and read receipts start enabled even in **Paranoid**.
You can turn either off independently. Saved activity and alert choices
stay in effect when you switch preview levels or change **Start from**.
Resetting all Custom choices also resets activity and alerts, so review
them before saving.

## Private router lists

In [private directory mode](PRIVATE_ROUTER_DIRECTORY.md#run-a-router-with-a-private-list)
each router profile uses its own locally provisioned signer, list, identity
and approvals. It suppresses LAN announcements and peer list exchanges.
An approved upstream still sees the connecting IP, the advertised private
endpoint and the router's public identity. An upstream outside this mode
can share those details. A connection can outlive removal from the list
until the next local refresh. Keep group listeners on a trusted network.
Account and device membership checks remain separate work.

## Restricted profiles

[Device allowlists](PRIVATE_ROUTER_DIRECTORY.md#restrict-a-profile-to-specific-routers-and-devices)
change what the first router can observe. A restricted profile proves its
stable device key to an approved peer on every submission. That peer can
link submissions from the same device across IP changes. A public key
identifies the profile's device, independently of its chat account.
Ordinary profiles retain anonymous first-hop submissions. Restricted
profiles reject those submissions, hide peer lists and skip LAN discovery.
Each profile has its own local rules. Revoking a device closes connections
and stops new mailbox access. Existing ciphertext can remain on disk
until normal retention or eviction removes it.

In the [managed group pilot](PRIVATE_ROUTER_DIRECTORY.md#run-a-managed-group-pilot),
client administrators and members with access to the local policy can
read the group's account IDs and device keys. The router policy uses
public device keys without account IDs. The initial handshake reveals
that a peer requested managed routing. The signed, encrypted invitation
contains the group label. Public handle publication, outside relay hints
and automatic directory replication are disabled. Each member still needs
to check the contact's safety code. Rules take effect on each machine
when its own copy changes. Never reuse an identity between groups.

## Optional middle routers

A [separate signed list](PRIVATE_ROUTER_DIRECTORY.md#use-a-backup-path-for-dms)
can authorize a third router when the two usual routers have no direct
link. The first router can learn the destination router during the initial
direct check. The middle router learns the adjacent router identities and
can observe timing, direction and padded sizes. A client with an approved
path can check whether a named onward router is connected. Checks carry
no contact names, message text or callback address. Replies follow the
same connections. An affirmative answer describes a momentary path.
It cannot confirm storage or delivery.

## Router media permissions

You can [stop uploads to a router](MEDIA.md#stop-uploads-to-a-router)
without disconnecting. Wobbegong saves the endpoint and public key in
this profile so the restriction follows the key across addresses. Routers
can still store sealed mail and directory records, see traffic timing and
sizes, and serve existing media. Other people in the conversation can
still upload their own copies. To avoid using that router entirely,
choose **Block key** in **Mesh and routers**.

## Forwarding limits

Relays keep a short in-memory record of sealed frame fingerprints to
discard duplicate traffic. A relay can recognize identical ciphertext
during that window. The record holds at most 8,192 entries. On each new
forward, the relay discards entries at least ten seconds old. All entries
disappear on shutdown. It contains no destination, account name or message text. It
is never written to the mailbox or logs. Fresh retries use new envelopes.

## Optional router control

A [router claim](ROUTER_LINKS.md#link-your-own-router) creates a new
control key in the account's encrypted vault for that router alone. The
router stores the public key and whether the controller paused uploads.
It can recognize requests from the same controller and observe network
addresses, timing and traffic volume. The claim sends no account name,
contact list or messaging keys. The linked account can inspect uptime,
drain status and whether new uploads are allowed.

Keep the private invitation and eight-digit code out of shared terminals,
logs and chat. They may remain in terminal scrollback or clipboard history.
Anyone with access to the router's local daemon credentials can start or
approve a claim or revoke the current controller. Keep the account vault
locked when unattended. Revoke a lost controller on the router with
`wbg router unclaim`. Removing the account's saved key alone leaves the
router's approval in place. A backup may contain a copy of the key.

## Browser layout

Open **Settings → View**. New profiles start in
**Simple** with the desktop Inspector closed. An explicit choice of
**Advanced** stays in place. Use **••• → Inspector** in a conversation
to see threads, members or security. Advanced starts with technical details
expanded. Phones show one pane at a time. In v0.1.6, use **Account and
Vault → Browser layout**, where Advanced was the default.

Changing the layout leaves permissions and security checks in place. The
browser remembers the choice at this address and port for future tabs.
Existing tabs keep their view. If browser storage is unavailable, only the
current tab changes.

Choose **Theme** and **Accent color** independently in **Settings →
Appearance**. **System appearance** follows light and dark mode. Each accent
adapts to both. Pairing uses the same choices before you unlock the vault.
These settings are visible to other people who use this browser profile.
The app accepts only built-in names. A settings code cannot load a style
sheet, image or script.

[Transfer browser settings](../clients/wobbegong-secure/README.md#transfer-browser-settings)
selects only **Theme** by default. **Accent color**, **Browser layout** and
**Quiet hours** are optional. Anyone with the code can read the selected settings, including
an enabled schedule. Preview the changes in the receiving browser and choose
which to apply. Leave accent and layout unchecked when copying to an older
client that does not recognize them. The code carries no account data,
permissions, router approvals, privacy controls or network and storage settings.

### Unread conversations

Choose **Unread** in Direct Messages
or a Space to see unread conversations in the open account. The list
shows names and counts. Opening it does not fetch message previews or
send read receipts. Opening a row or closing the list over a chat can
mark visible messages as read. Use **First unread** in a DM to reach
older messages outside the current page.

DM counts come from this vault. Channel counts cover incoming messages
observed in this session since unlock. They can miss posts during a
disconnect and reset on lock. Pending invitations, Discord archives and
other accounts are outside this list.

### Automatic DM video saving

[Automatic saving](MEDIA.md#video-transfer-and-playback)
applies to one vault in one browser at the app’s current address and port.
A new vault starts with automatic saving off, even if someone enabled it
in an older build in this browser. The encrypted vault holds a random
label for this preference. The browser can remember the choice under that
label without storing an account ID. People using the same browser profile
can see saved preferences. The label grants no account access.

Disabling automatic saving stops new saves. Cancel any active save in the
player and manage existing copies separately. Manual saves still work.

<a id="development-build-after-v014--quiet-hours"></a>

## Quiet hours

In **Settings → Notifications → Quiet hours**, enable the schedule, choose the
start and end times, then select **Save quiet hours**. The suggested
schedule runs from 10 pm until 7 am in the device's local time. During
that window Wobbegong suppresses message sounds and desktop notifications.
Unread counts and calls continue. The app never replays silenced alerts.
Switching global alerts off or muting a DM still takes priority.

The browser stores the schedule locally for this address and port. Tabs
at that address share the setting. A different browser, port or device
can have its own schedule. If storage is unavailable, the change lasts
only in the open tab.

The Android development app uses a fresh local address on restart.
The [phone display preferences](../clients/wobbegong-android/README.md#transfer-display-settings)
are stored outside the chat database in private app storage. They include
the local schedule so the phone can load it at launch. They contain no
account identifier or permissions. Quiet hours do not silence Android
mailbox alerts.

## Android development trial — mailbox notifications

Android notification permission alone starts no network checks. Choosing
**Enable checks** schedules a temporary job. Android receives a comparison
value derived from the device public key and the saved router pin, the
current network handle and the schedule start time. The job expires
after eight hours and does not persist across reboot. Changing networks
can stop checks. A request already sent may finish during a transition.

The router sees a device key, IP address and timing even with the vault
locked. The worker holds the existing profile lock, verifies the saved
router and asks only about that device's queue. It never starts the chat
engine, decrypts the message database or acknowledges mail. The notification
reveals possible activity to Android without including a sender, message
or count. No push provider is involved. [Turn off checks](../clients/wobbegong-android/README.md#try-mailbox-notifications)
from Account and Vault. Disabling Android notification permission also
prevents new checks.

**Save sealed mail** is a separate choice. It allows an additional
temporary copy of up to 32 sealed envelopes (120 KiB) in the phone's
private, non-backup storage outside the chat database. The router sees
the request and can infer how much was returned. A check neither removes
the originals nor extends their retention on the router. An existing
notification-only schedule cannot silently start copying.

At unlock the client checks the device and saved router again, rejects
copies eight hours old or older, and applies the ordinary DM and receipt
checks. The app removes the temporary file after processing. If your phone
runs out of storage while saving a message, the app keeps the sealed
batch for another attempt. Free some space, then lock and unlock the
vault before the original eight hours are up. Retrying does not extend
that deadline. If you stop checks or reboot, an existing file can remain until the next unlock.
Expired ciphertext may therefore stay on disk past the processing deadline.

## Local passphrase changes

The Linux [passphrase command](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#change-a-vault-passphrase)
requires a stopped daemon and the current passphrase. It re-encrypts a
private snapshot on the same filesystem, checks the account and database
integrity and atomically replaces `vault.db`. It preserves the existing
salt, identity, contacts, keys and history. Normal completion removes
temporary files. An interrupted change can leave a private
`.vault-rotation-…` directory containing an encrypted snapshot. Protect it
like a backup. Existing copies may still open with the old passphrase.
Changing the passphrase does not revoke a compromised identity.

## Replies in Space threads

Choose **Thread** on a channel message.
Everyone in the Space can read replies. Each thread keeps its own unsent
text in the current tab. Switching threads or channels leaves the draft
where you wrote it. A delayed send clears only the text you submitted.
Locking the vault, reloading the tab or losing Space access clears drafts.

Choose the reply count to read a thread even if its first post was deleted.
**Original message unavailable** means the first post is missing from the
loaded history. The app shows any replies you still have permission to read.

## Edited and deleted messages

A live edit updates the quoted text
in a reply draft. Deleting the original removes the quote and leaves your
unsent text intact. When a search result changes or a change arrives during
a search, the browser keeps your query and prompts you to search again.
A history page already on its way cannot put the old version back.

When you delete a DM you sent, the sending vault cancels queued copies
of the original and its edits. A failed send cannot put a deleted edit
back in the queue. Opening an older vault also removes leftover queued
edits for deleted messages.

**Removal request queued** means your vault saved a signed request in
the same transaction as the deletion. Keep the account unlocked and
connected to send it. If the route is down, Wobbegong retries with up
to 30 seconds between attempts and can resume after a restart. The
request can stay in your encrypted queue indefinitely while the route
is unavailable. A successful handoff ends retries. It does not prove
that the recipient erased their copy. Packets already in transit or
stored by a router may arrive first.

**Deleted here only** means the managed mesh does not allow this kind
of request. The other person keeps their copy. The separate **Delete
for me** action on a received message always stays local.

An edit can arrive before its original DM. The receiving vault keeps the
newest authenticated edit for that sender and message until the original
arrives, for up to seven days from first receipt. It survives a restart
and stays out of history, search and notifications while it waits. An edit
alone does not send a delivery receipt. Deleting the message or blocking
the sender clears the waiting edit.

The vault holds edits for up to 16 missing messages per contact and 128
in total. At capacity, it can still update an existing entry. If there's
no room for another entry or the original arrives too late, you may see
the original text. Expired entries are cleared on vault open or when the
vault next processes an incoming DM.

The author can delete their message. A Space owner can also remove someone
else’s channel post. When the browser receives the deletion, it closes the
message’s image preview and removes draft attachments that reference that
message. An independent message can still authorize the same file. Saved
downloads, copied text and screenshots can survive deletion. A disconnected
browser needs to learn of the change before it can apply it. If it missed
the live event, the browser applies the same cleanup when refreshed history
marks the message deleted. A message missing from a page may simply be older.

When the vault processes a DM or Space deletion, it records opaque file
identifiers and clears the message in one transaction. Old attachment
references then stop working for previews, downloads and resending unless
another accessible message still grants access. Deleting that last message
closes access, even if encrypted parts are cached on disk. This does not
erase those parts, affect copies already exported, or reconstruct identifiers
that older versions discarded before recording the deletion.

### Local DM timers

Open a DM and choose **Inspector →
Security → Auto-delete in this vault**. Choose **1 day**, **7 days** or
**30 days**, then review and confirm the change. The timer starts off.
It applies to both sent and received messages saved in this conversation
after you enable it. Each 24-hour day counts from when this vault saves
the message. A delayed delivery gets its full time here.

Each timed DM shows the local date and time
scheduled for removal from this vault. An older message can have a
different deadline or no timer at all. The app uses the vault host’s
clock to decide which timers are due. Your contact does not receive
your deadline or timer settings.

Changing the duration leaves existing deadlines alone. Choosing **Off**
and confirming cancels only timers that have time left for this DM.
Expired messages stay scheduled for removal even if the cleanup check
has yet to run. Edits and retries do not restart a timer.

When a browser reconnects after missing updates, it reloads the current
DM page and clears older search excerpts and file previews. Unsent text
stays in the composer. You may need to select an earlier quote or shared
file again if the refreshed page cannot confirm it. Reopen **Manage local
copies** to see a fresh list.

The app checks about every 15 seconds while the vault is unlocked.
If the app was closed or locked, it removes overdue content at the next
unlock before showing history. A suspended or older app, storage errors
or a slow device can delay cleanup. The device clock matters. Moving it
forward can delete messages early.

Expiry clears local text, reactions and attachment access even for unread
messages. It cancels queued sends and updates, without sending a removal
request. Browsers using this vault share the result. A deleted entry
retains identifiers and delivery information to reject old content.
File transfers, reuse and scheduled repairs check the source deadline
even between cleanup runs. Another message can still grant access to
the same file. Continuing a repair through that separate message
requires selecting it again.

Messages are stored in the encrypted vault until cleanup. Timers cannot
recall a packet already handed off or erase a peer's copy, a router's
copy, previously exported files, screenshots or older backups. Encrypted
file parts can remain cached. Keep independent backups in mind if you
restore older history.

### Delete for me

Choose **Delete for me** on a DM
you received. Confirm to clear its text, reactions and attachments from
the current vault. You can also [use a private terminal](../crates/wbg-daemon/README.md#delete-a-received-dm-from-this-vault).
If the message has changed, review it again before deleting.

Every browser connected to this vault shares that history. The sender
keeps their copy and receives no deletion notice. A deleted entry remains
with its message ID, sender and delivery information so retries and late
edits cannot restore the text. A different message can still grant access
to the same file. Earlier backups, reports, screenshots and files saved
outside the vault can survive. You cannot undo this action in the app.

When checking a stopped vault or estimating its media storage, Wobbegong
ignores attachments from expired DMs. Another unexpired message can still
grant access to the same file. The check leaves the encrypted backup
unchanged, so it can still contain expired messages.

## Before joining a Space

Open **Space invitations** in Chats.
Choose **Review** next to a pending invitation. If someone gave you a
code, open **Spaces & channels**, paste it and select **Review invitation**.
Check the owner’s full account ID with someone you trust. An invitation’s
display name can be misleading.

Read the member count and all the rules. To join, tick **I agree to these
Space rules**. If the owner added house rules, read the separate box and
tick **I also agree to the owner’s house rules**. Select **Accept and join**.
To clear a pending invitation
locally, select **Dismiss invitation**. Dismissing leaves the owner’s member
list intact. Ask the owner to remove you if you want to leave that list.
Another invitation may arrive. Blocking requests from that owner clears
their pending invitations and prevents new ones.

**Before acceptance**, the owner has already sent an encrypted key and
listed your account as a member. The client verifies the
signed roster and keeps the invitation unopened in the encrypted vault.
It does not join channels, fetch history, adopt the invitation’s routes or
open that key during review. Older clients can open invitations for Spaces
without house rules directly. They cannot verify new house-rule invitations.
Each pending offer expires seven days after first receipt. The vault holds
up to 128 offers totaling 8 MiB of invitation data. Dismissing or expiring
an offer does not invalidate a separately copied code.

**When you accept**, the client checks for a newer signed removal using
the local cache and already connected routers. A signed invitation still
works offline, so the device may learn about a removal later. Membership
and the acceptance record are saved together. **Space rules** shows the
current version and the local acceptance time. Owners and people who
joined on older builds may have no recorded agreement.

**Creating a Space with house rules.** In **Spaces & channels**, expand
**Add house rules** before creating the Space. Use up to 2,048 bytes of
plain text. Anyone with the invitation can read it. The text is fixed
for that Space. Choosing no house rules keeps the existing invitation
format. Changing the rules later is not supported.

The owner signs a digest of the exact text with the membership list.
Wobbegong refuses a changed or missing copy and requires separate local
agreement before activation. Leaving clears the text from the active
Space. A record of the accepted digest prevents a different version
from silently replacing it on rejoin. House rules cannot grant software
permissions, impose automatic deletion or prevent an outside recording.
An owner does not receive proof of a member’s agreement.

For a [terminal walkthrough](../crates/wbg-daemon/README.md#review-a-space-before-joining),
run `wbg spaces list`. Keep invitation codes private.

### Who can create channels

Only the owner can add channels to a Space. Choose **+ Channel** in a
Space you own, enter a name and choose the channel type. Other members
can still post in existing channels and threads. Earlier clients could
create a channel visible only on one member’s device. This change leaves
that local data in place. Ask the owner to create the intended shared
channel before posting there.

New invitations include an owner signature for the channel list. A
current app can open that list offline, but it may be out of date.
With an older invitation, the app can accept membership and wait for the
owner’s signed network record before adding channels. Reconnect to update
the list. If the app cannot verify the directory, ask the owner for a
new invitation. A signed removal still takes effect without that list.

### Older Spaces and missed updates

Older versions could use one network record for several Spaces from the
same owner. This can hide updates, including a member's removal.
The client warns about older records in the audience, rules and
invitation reviews. The warning means there is a risk, even if this
device knows of only one Space from that owner.

If another active Space in your vault already uses the record, you can
review or dismiss the invitation. Joining is blocked even offline. Keep
your current Space. Ask the owner to create a replacement on an updated
build and invite the intended members again. Old history stays in the
original Space. Avoid sharing sensitive material there.

The client keeps the record it accepted for an active Space. Later
updates cannot silently switch it to a different record. A newer signed
membership list that removes you still takes effect when received.
This cannot recover updates that never reached the device.

### Check an original Space post

Open **Signed post** next to a new Space message.
Wobbegong checked the original author's account signature over the Space,
channel, message and account IDs, display name at posting, reply and thread
links, timestamp, text, attachment details and link preview. The author
supplies the name and time. This check cannot verify a person's real identity,
the accuracy of the post or other members' reactions.

**Unconfirmed post** means there is no matching signature on file. Older
clients can send or forward a post without one. Anyone able to write shared
history could have supplied that version. Verify important requests with
the author separately. A new client rejects a mismatched signature and
can confirm an existing unchanged copy if its proof arrives later.

The signature and public identity travel inside encrypted Space history.
They contain no route or private key. As with any signed content, someone
who receives it could show it to others. Editing or deleting a post removes
the original proof from the current vault. This does not erase earlier
exports, snapshots or copies held by others.

### Check an edited Space post

Open **Signed edit** beside a post to see what
Wobbegong checked. The account that signed the change approved that text
for this message, channel and edit time. The signature does not verify the
account holder’s real name, original post, attachments or reactions. The
time comes from the signing device.

**Unconfirmed edit** means this vault has no matching author signature.
An older app may have saved or forwarded the change without it. Check with
the author separately before acting on the text. An unsigned edit in shared
history cannot replace a post already here. A valid signed edit can correct
an unconfirmed copy even when the unconfirmed timestamp looks newer.

Current clients keep only the latest matching proof with the post, remove
it on deletion and pass it along in encrypted Space history. Older clients
can omit the proof or accept unconfirmed replacements. Keep every client in
the Space up to date. Removing a saved proof cannot erase older exports or
copies retained by other people.

### When Space history is missing

The client checks the latest known history before
replaying older posts or publishing a replacement snapshot. If a router
cannot supply the snapshot, some earlier posts can stay hidden. You can
still write locally. Keep the original device and reconnect to the
trusted routers. A member with the complete history can publish it again
on the next update.

The client applies known deletions even when another router is unavailable.
Publishing waits for consistent replies from the routers it can query.
A disconnected network can still hide a newer deletion, and two members
can update history at the same time. These checks cannot recall exports,
screenshots or independent copies.

## Save your own Space posts

Open **Space rules**, acknowledge the plaintext
warning and select **Download my posts** on the desktop or in a paired
browser. Your browser saves `wobbegong-space-posts.json` on the device
you are using.
You can also [save from the terminal](../crates/wbg-daemon/README.md#export-your-space-posts).

On Android, choose **Save my posts in Android**. The system file picker
locks the vault. Unlock it, reopen the same Space’s rules, check the
warning again and choose **Save my posts in Android → Save my posts**.
The app checks the account and Space again before writing. Leaving and
rejoining requires choosing a file again. Keep the app open until the
save finishes. Your file provider may sync the readable copy or retain an
empty or incomplete file if you cancel.

**Keep the file private.** It includes the current text you wrote and
creation and edit times. That text can contain personal information, links
or codes you pasted. It stays readable after locking the vault, removing
the Space or deleting a post. The export makes no request to a router.

Only active members, including the owner, can export. The vault marks
new posts composed here and keeps that mark through your local edits.
A name or account ID in shared history cannot establish that this vault
wrote the text. The export counts skipped posts attributed to you for
which local origin is unconfirmed. These can include posts from older
builds, restored history or text changed by a remote update.

Deleted posts, attachment-only messages, files, reactions and other
people's posts are excluded. No author IDs, attachment keys or reply
metadata are added. The export stops without a partial file above 10,000
eligible posts or 8 MiB of text. Save what you need before removing
the Space. Removing it never creates an export.

## Remove a Space from this vault

Members can open **Space rules**, review the Space
name and channel count, tick the acknowledgment and choose **Remove from
this vault**. From a terminal, run `wbg spaces remove-local SPACE_ID` and
check the printed details. Press Enter to cancel or type `REMOVE` to confirm.
Owners cannot use this action on their own Spaces.

This deletes the vault's channel history, reactions, pending channel sends
and Space keys. It also closes the Space's calls and clears its drafts in
connected browsers. A separate DM or Space can still grant access to the
same file. Encrypted blocks may remain in local storage. The vault keeps
the Space ID, owner, membership epoch, a local removal counter, previous
rules acceptance and opaque media identifiers so it can recognize old records.

The owner receives no removal request. Your account stays on their roster
until they remove you. Earlier posts, copies already sent and other people's
history remain. A cached update or a repeat of the old invitation cannot
automatically restore this Space. Old confirmations stop working, including
after a restart. You can still deliberately review and
accept a valid pasted invitation. Rejoining can restore history that other
members made available. Ask the owner to [remove your account](#space-removal)
to end membership and rotate the keys.

## Review a Space invitation

Open **Inspector → Members** in
the browser or Android trial.
Select a contact or paste a saved contact’s account ID. Choose **Review
invite** to check the Space, verification status and recipient. Expand
**Full account ID** if names look alike. Cancel leaves access unchanged.

**Add member** immediately grants access to all channels and threads.
The recipient may see earlier messages even if you never copy the invite
code. **Reissue invite** resends access to an existing member. If someone
else changes the roster during review, refresh and review again. The
daemon checks the Space ID, name, owner, key epoch, member list and older
record warning along with the recipient’s ID, name and verification status
before granting access. If the review is unavailable, update the host
and reload the app. There is no direct grant route in the paired UI.

`wbg spaces invite SPACE_ID CONTACT_ID`
shows a review by default in an interactive terminal. Check the Space and
recipient, then type `add` to grant access or `reissue` to resend an existing
member’s invitation. Press Enter to cancel. The same access and history
rules apply. Keep the returned code private and out of logs.

Use `wbg spaces invite SPACE_ID CONTACT_ID --review` to require review.
It stops without granting access if an interactive terminal is unavailable
or the host lacks review support. **Without `--review`, piped or unattended
commands can grant access immediately.** The direct invitation API
remains available to programs with the host's local control credentials.
Restore a removed contact before inviting them again.

The review catches outdated or mismatched requests. An authorized session
can still request and submit a current review. Only pair browsers you trust.

<a id="development-build-after-v014--space-removal"></a>

## Space removal

As the Space owner, open **Inspector → Members**. Choose **Review removal**
beside a member or paste their full account ID and choose **Review removal**.
Check the Space, account ID and verification status. Choose **Cancel** to
leave access unchanged or **Remove member** to confirm. An account removed
from your DM contacts can still belong to the Space. Check the full ID when
there is no saved contact name.

In a terminal, run `wbg spaces revoke SPACE_ID MEMBER_ID`. Press Enter to
cancel or type `REVOKE` to confirm. Redirected input cannot confirm removal.
The browser and CLI both require a new review if the owner, Space name,
membership, epoch or displayed contact details change before confirmation.
An older host cannot complete a reviewed removal. The direct removal API
remains available to programs with the host's local IPC capability. A
paired browser cannot call it.

Removing someone rotates the Space keys and blocks invitations to that
account in this Space. The restriction survives a restart. To reconsider,
the owner opens **Inspector → Members → Excluded from this Space**, checks
the person and Space, then selects **Allow invitations again** and confirms.
This leaves the person outside the Space. A separate invitation grants
membership immediately and may expose earlier messages.
If the recipient has already learned of the removal, send the new
invitation code privately. When the key epoch is unchanged since
removal, the recipient must paste and approve that new code.

From the owner’s terminal, `wbg spaces list` shows the Space ID, current
epoch and any `revoked_members`. Use
`wbg spaces lift-revocation SPACE_ID MEMBER_ID --epoch EPOCH` with those
values. Refresh the list if the epoch changes. Older clients that manage
the owner’s vault can silently reinstate a member on invitation.

New invitations and membership updates contain the active roster and omit
the owner’s list of removed accounts. People who saw an older roster may
still infer who left. Earlier packages, including queued ones, may contain
the list. A restriction follows the account ID, not a person’s other accounts.

When this vault receives an authenticated Space removal, it saves opaque
identifiers for the attachments still in that Space's history. The same
encrypted database transaction removes the managed history and Space keys.
Old file references then fail for downloads, previews and resending, even
when ciphertext is cached. A separate live message in a DM or another Space
can still authorize that file. Deleting the last independent reference makes
the old identifier unusable again.

The identifiers contain no filenames or file keys. They stay in this vault
across restarts. The check applies to removals recorded by this build.
It cannot reconstruct references erased by earlier builds or retract
plaintext, keys or messages someone already copied. An offline device needs
to receive the removal before it can enforce it.

## Temporary DM sharing

[Temporary sharing](MEDIA.md#share-a-local-original-temporarily) gives one
desktop permission to offer an existing encrypted DM file to one connected
router for a limited time. The router sees the usual opaque file handle,
size and timing and can recognize repeat requests for that copy. Stopping
the grant prevents future uploads under that grant. It cannot recall bytes
already transferred, cancel independent repairs or erase another person's copy.

Only a complete upload acknowledgment can trigger a private hint over the
existing encrypted conversation. The contact can infer when you were
sharing. The hint names the original message, attachment position and time.
It includes no filename, key, router address or file handle. The sender
keeps no retry entry for it. Normal routes can delay delivery. Recipients
ignore hints older than two minutes and require a matching DM with a
verified, unblocked contact. The hint grants no access and triggers no
network lookup, storage credit or automatic download.

<a id="development-build-after-v014--blocking-a-contact"></a>

## Blocking a contact

In a direct chat, open **Inspector → Security → Block DMs** and confirm.
The encrypted vault keeps the block across restarts. Muting only silences
alerts. Blocking new requests in account settings affects unknown senders.

Blocking an existing contact stops new outgoing DMs and direct calls. The
client authenticates incoming DMs to keep the session synchronized, then
discards their content without sending a receipt. Unblocking cannot recover
that discarded content. Old chat history and keys stay in the vault.

Pending sends pause and can resume on unblock. A message already in transit
cannot be recalled. Messages delayed in a mailbox until after unblocking can
still arrive. Shared spaces and signed deletions remain separate. Blocking
does not prevent network traffic or tell the other person you blocked them.

### Remove or restore a contact

After blocking DMs, choose **Remove from contacts** and confirm. The contact
leaves the active chat list, DM search and unread counts. This keeps the
original messages, saved files, safety code, pending sends and keys in the
vault. The unlocked owner can still access retained data, including through
the local API. Removal does not erase data on either device.

Open **Settings → Privacy → Removed contacts** and choose **Restore** to
return the contact to the list. The block stays in place. If you want to
resume contact, review any pending messages first, then choose **Unblock
DMs** in **Inspector → Security**.

<a id="development-build-after-v014--private-dm-reports"></a>

## Private DM reports

For a received DM, choose **Report** to preview its sender ID, message ID
and edit indicator. **Include message text** starts off each time. Review
the text for personal information, links or invitation codes before copying.
The app leaves out attachments, previews, reactions and other messages.

**Copy report** puts the exact preview on the system clipboard. Wobbegong
does not submit it to a moderator or contact the sender. The report is
unverified text that anyone can edit. Share it only with a trusted recipient.
Closing, locking, editing or deleting clears the preview. Copies already on
the clipboard, synced to another device or shared elsewhere can remain.
Reporting does not block the contact.

## Local traffic history

The router keeps [daily activity totals](ROUTER_LINKS.md#check-whether-the-router-is-doing-work)
for seven UTC days, split between linked and unclaimed operation. The
local operator can see days with activity, envelope counts, forwarded
bytes and mailbox outcomes. These rows contain no identifiers or message
content. They are unavailable to paired browsers and linked accounts.
The running router prunes older totals at its next checkpoint. A stopped
router retains its last saved files until it runs again.

The operator can separately [share one hour of router activity](ROUTER_LINKS.md#share-one-hour-of-router-activity)
with the currently approved account. Sharing is off by default. Each explicit
request returns aggregate counts since the operator opted in. Nothing is
pushed. Earlier totals, including those from previous account links, stay
local. Repeated reads can reveal timing, especially on a quiet router.
The window clears after an hour or when the operator runs
`wbg router traffic stop-sharing`, restarts the router or unlinks the
account. The account can keep results it already received. These counts
earn no credit.

Only the sender's unlocked account can see its aggregate totals for
delivered and read DMs in Network diagnostics. Those counts are based on
saved messages. They do not identify which router delivered them.

## Private-alpha identity, storage and cleanup — 2026-10-18

The [current plan](PRIVATE_ALPHA_PLAN.md) uses pseudonymous accounts. Identity
confirmation compares cryptographic account keys through the existing invite
ceremony; it requires no legal name, email, phone number or government ID.
An owner's private tester permission is distinct from a product contact binding.

Storage progresses from local testing to invited friends to untrusted hosts.
Encrypt before transfer and withhold payload decryption keys from storage roles.
This requirement does not claim zero-knowledge proofs or hide size/timing/address
metadata. Declare those separate privacy limits and keep provider and key roles
separate. Replication status needs actual scoped evidence.

VM fixtures may be explicitly reset and cleaned in their owned disposable scope.
Human testing requires a working encrypted backup/restore path with reviewed
authority and deletion/rollback semantics. No password fallback or new recovery
format is selected by the plan; ADR 0012 remains the implemented authority limit.

Review remote object/lease expiry, renewal, grace and authorized cleanup before
relying on shared storage. Inactivity and zero storage contribution alone do not
authorize deletion of human identities or local history. Retain direct/local and
control exemptions, and describe remote unknown/deletion-request states honestly.
External media contact requires local provider consent; uploaded/permitted caches
need explicit bounds and deletion. None of these planned behaviors is promoted
to implemented or reviewed merely by this clarification.

## Privacy principles

1. **Endpoints encrypt first.** Native message bodies, files, filenames,
   thumbnails, captions, transcripts, reactions, edits, reply relationships,
   polls, and other semantics are encrypted before a carrier, relay, mailbox,
   homeserver, object store, TURN server, or SFU receives them.
2. **Every role sees only what it needs.** Use separate role-local keys,
   capabilities, handles, identifiers, retention, and logs. No non-endpoint
   service principal receives both content-bearing payload and a usable content
   key for the same scope. An explicitly authorized, conspicuous decrypting
   participant is an endpoint for its separately disclosed recipient scope or
   epoch, not ordinary infrastructure. The only endpoint-like service exception
   is an explicitly authorized, conspicuous decrypting task recipient for a
   separately created manifest-bound job copy; it receives no source room/object
   key or unrelated data and remains prohibited from external execution by the
   active workload-safety moratorium.
3. **Disclosure is specific and visible.** A report, bot, importer, recorder,
   publisher, remote compute worker, rich notification, or external media
   provider receives plaintext only after the user sees its operator, purpose,
   fields, recipients, destination, retention, and reversibility.
4. **No silent downgrade.** A ciphertext-only path does not fall back to
   platform-readable content. Tor/I2P-only policy does not fall back to
   clearnet. An available generic wake replaces rich push when the richer path
   cannot keep content E2EE; otherwise the client exposes foreground/manual
   sync or a queued state without promising delivery.
5. **Local and replaceable by default.** Search, previews, diagnostics, exports,
   telemetry inspection, and ordinary history should work locally where their
   declared custody mode permits. No project service is mandatory.
6. **Minimize correlation.** Use room-, contact-, path-, lease-, job-, wallet-,
   and role-scoped pseudonyms rather than one portable identifier across every
   plane. Rotate short-lived handles and keep semantic identifiers encrypted.
7. **Retention is bounded and honest.** State the purpose, controlling role,
   expiry, renewal, and deletion authority for every retained category. Never
   describe a request, acknowledgment, key deletion, or tombstone as proof that
   hostile or independent copies were erased.
8. **Privacy does not erase safety or legal roles.** User-authorized evidence
   disclosure and role-specific operator workflows replace universal scanning,
   general monitoring, key escrow, and a content backdoor.

## Role and data inventory

The table describes the intended maximum normal data flow. Deployments must
publish their actual version; a role that combines functions inherits every
combined observer set and must not claim separation between itself.

| Role | Data it may receive or retain | Native plaintext/key access | Required privacy boundary |
| --- | --- | --- | --- |
| Authorized endpoint | Decrypted content for joined scopes; device/room keys; local indexes; contacts; selected recovery and wallet state | Yes, for the user's authorized scopes | OS-protected secret storage, encrypted local state/search, screen-lock rules, device revocation, explicit history sharing, local retention and export controls |
| Homeserver/community provider | Encrypted room/control envelopes, room-scoped outer authorization needed for service, queue/retention state, account and abuse metadata | No native content plaintext or content keys unless separately joined as a conspicuous decrypting endpoint | Opaque scope-limited identifiers, bounded logs/queues, no silent content index, replaceable/self-hostable role |
| Carrier adapter or external platform | Padded ciphertext envelope, opaque path handle, expiry, required platform account/channel metadata, timing and size | No native plaintext, room keys, identity/recovery keys, address book, or another adapter's token | Sandboxed capability and token store; per-adapter metadata disclosure; unsupported when opaque transport is not permitted |
| Directory, DHT, rendezvous, or bootstrap | Minimal public handle or blinded/capability-derived record, expiry, network query metadata | No room content, social graph, private route candidate, portable root secret, or content key | Multiple replaceable views, bounded retention, enumeration/eclipsing analysis, no global identity requirement |
| Relay, TURN, or native tunnel hop | Adjacent route handles, lane/quota/expiry, endpoint connection metadata; TURN sees transport flow | No message/media key or arbitrary-destination authority | Reservation-scoped forwarding, no open proxy, relay-mode peer-IP protection with honest relay/network observer disclosure |
| SFU or keyless media edge | Protected media frames and the minimum reviewed RTP/SFU metadata such as selected headers, layer/congestion information, size and timing | No usable media key or unprotected encoded frame | SFrame or reviewed equivalent, bounded forwarding role, exact media-metadata inventory |
| Mailbox | Recipient-scoped opaque envelopes, TTL, byte/count state, put/get/ack metadata | No content key or native plaintext | Receiver-gated request path, bounded amplification and renewal, delivery/persistence states kept distinct |
| Opaque-shard/object-storage host | One authenticated padded ciphertext shard/object, unlinkable handle, lease/audit/retrieval metadata and traffic | No object/room key, filename, plaintext hash, semantic identifier, or unrelated-object authority | Per-version random encryption, no convergent/global plaintext deduplication, bounded lease and locally scoped deletion |
| Cache/seed | Authorized verified encrypted block ranges, short-lived object/epoch capability, TTL and egress/concurrency state | No content key; opportunistic state never establishes durability | Separate seeding consent, rotating handles, integrity checks before advertising, no portable global reputation |
| Repair steward or placement witness | Padded inner ciphertext/shards, exact scoped source/target handles, coding commitments, topology, sizes, timing and bounded evidence | No content key, room authority, arbitrary delete/overwrite, or unrelated renewal | Cumulative read/write/egress/CPU limits, role/operator conflict rules, append-only replacement and expiring authority |
| Recovery guardian/witness/vault | One scoped share or key-plane checkpoint; encrypted vault/catalog and pairwise handles where assigned | No corresponding payload, locator/proof join coordinate, active identity signing key, current room/call key, or room semantics | Threshold and freshness policy, role separation, encrypted responses, no plaintext-share logs, visible single-guardian escrow if selected |
| Bot, extension, webhook, or integration | Only installed rooms/events/fields/actions, command invocation, and network destinations declared in its manifest | Only the exact plaintext permission class; continuous decrypting services are conspicuous room participants | Default deny, user and room consent, resource/egress caps, token isolation, retention declaration, permission diff and re-consent |
| Importer/exporter/publishing endpoint | User-selected source accounts, objects, fields, date ranges, destination, provenance and selected plaintext | Yes, only for selected material on an authorized endpoint | Preview exact disclosure; encrypted personal vault first; no ambient history or silent continuous bridge; provider lifecycle rules remain applicable |
| Push provider | Opaque wake hint and platform-required device/app routing metadata | No native content, filename, key, room, or unrestricted sender/recipient graph | Prefer an available generic wake; rich content only if device E2EE is preserved and explicitly enabled; expose delayed, denied, unavailable, foreground-only, and manual-sync states without promising delivery |
| Compute provider/verifier | Exact manifest-listed task material, job-local key, resource/runtime policy, input/output/checkpoint metadata | Yes only for a normal job explicitly labeled with that decrypting recipient set | Independent consented recipient/operator/region limits, isolation, one-use credentials, no room/identity/recovery keys |
| Capacity-federation validators | Future commitments, nullifiers, aggregate value transitions, contract/proof-policy commitments, state roots and finality evidence | No messages, rooms, contacts, object locators, plaintext bids, provider locations, task payloads, or personal storage-match state | Mandatory shielded profile, mature BFT, minimum ledger state, scoped disclosure only, no federation-wide viewing key |
| Future provider selected by a market | Exact service contract and the network/job/storage metadata necessary to perform it | It may learn selected-provider and task-specific details; compute may receive declared task plaintext | Market privacy never hides required service data from the selected party; separate encrypted delivery and settlement planes |
| Moderator or legal response role | User-selected report evidence, bounded context, reason/policy/case history, minimum account/service metadata, valid preservation material in its controlled scope | Only deliberately reported, public, or otherwise lawfully controlled plaintext; no universal room key | Need-to-know access, evidence blurring, protected identities, audit, expiry, appeal, and no central evidence warehouse by default |

## Data categories and purpose limits

### Identity, authentication, and recovery

The portable root identity is not a global analytics identifier. Public aliases
are optional; ordinary rooms and communities use scoped pseudonyms and
selective continuity proofs. Devices have separate revocable keys. Passkeys
authenticate a server session and do not replace the portable E2EE identity.
The base protocol does not require a phone number, advertising identifier,
government ID, or vendor account.

Recovery choices have different privacy and availability costs. `Local-first`
history keeps its encrypted data and unlock capability on authorized endpoints.
`Remote-guarded` history deliberately adds guardian, witness, and encrypted
vault observer sets and may lose offline access. Recovery factors and bootstrap
bundles are user-held authority material; Wobbegong must not create a hidden
project lookup path when they are lost.

### Native content and local indexes

Content, semantic headers, stable logical event IDs, relationships, filenames,
previews, and search terms remain inside E2EE. Local databases, cached plaintext,
and search indexes are encrypted at rest with documented screen-lock behavior,
key lifetime, rebuild, and secure-deletion limits. A server must not silently
build a native-room plaintext index.

`Open-membership encrypted` still means carriers receive ciphertext. Publishing
is a separate endpoint and copy with a visible destination, retention, indexing
and irreversible-recipient warning. A new device receives old history only
through an authorized, visible history-share or recovery action.

### Delivery and network metadata

Every adapter must publish what it observes. At minimum, consider endpoint IP
or account identity, relay adjacency, room/channel or object handles required by
the substrate, timestamps, packet sizes, rates, retry/failure behavior,
notification metadata, and lane/modality inference. Padding, batching, cover
traffic, rotating tags, and multiple paths can reduce some correlation but do
not defeat a sufficiently capable timing/volume observer.

The route presets communicate different observer sets:

- **Private relay:** peers do not learn one another's IP addresses, but the
  relay and networks see connection timing, volume, and endpoints.
- **Direct P2P:** both peers explicitly consent to learning network addresses;
  it can reduce infrastructure custody but is not the privacy-safe group
  default.
- **Anonymity network:** uses only permitted Tor/I2P paths and never probes
  clearnet as fallback; local networks may still infer use of those systems.
- **Resilient multipath:** may copy independently padded ciphertext across
  routes, increasing bandwidth, battery, account-metadata, and intersection
  exposure in exchange for availability.

### Cooperative-capacity data

Contribution is separate opt-in consent per storage, mailbox, cache, repair,
relay, media-edge, compute, verification, guardian, or clearing role. Its UI
must show current limits, measured use, observer metadata, useful-versus-
advertised capacity, leases, privacy mode, pause, and drain. Installing or
joining does not silently opt a device in, and updates/restarts never broaden
consent.

Accounting and audit records use role- and domain-scoped identifiers and must
not contain conversation, contact, filename, content-hash, room, object-locator,
or portable-identity fields. Personal storage matching is nontransferable and
separate from a wallet. Provider diversity signals such as IP prefix, ASN,
region, device, or operator key are correlation-prone heuristics, not proof of
independence; disclose their source, freshness, and observer set.

### Moderation, reports, and operational cases

Private E2EE content enters a moderation or legal workflow only when an
authorized endpoint deliberately selects it, a conspicuous decrypting endpoint
already has access, or it exists as a separately published copy. Before a
report, show the exact plaintext, surrounding context, provenance, recipients,
operator, purpose, retention, and appeal/access rules. Metadata-only signals
must stay metadata-limited.

Case records retain only what the responsible operator controls and needs for
the declared workflow. Reporter identity, small-group membership, private
evidence, and moderator notes need separate access controls. See
[`MODERATION.md`](MODERATION.md) and
[`LEGAL_OPERATIONS.md`](LEGAL_OPERATIONS.md).

## Metadata and unavoidable disclosure

E2EE and future shielded settlement do not automatically hide:

- IP addresses, carrier accounts, network routes, timing, duration, packet
  sizes, traffic volume, retry and failure behavior;
- IRC nick/channel/account data or external-platform object and account IDs;
- TURN/SFU connection and necessary media-header/layer/congestion metadata;
- mailbox, shard, repair, cache, audit, and lease traffic patterns;
- which provider won a resource job, job size/class/deadline/locality, artifact
  bursts, rare CPU/GPU/storage classes, small bidding cohorts, or task plaintext
  deliberately sent to providers/verifiers;
- wallet/network timing, scoped disclosure recipients, validator membership,
  final roots, and aggregate ledger movements; or
- endpoint compromise, recipient forwarding, screenshots, OS-level recording,
  analytics performed by a deliberately contacted third party, or legally
  compelled disclosure by a role that possesses data.

Privacy labels must name the observer set and assumptions. “Encrypted,”
“shielded,” “no-Google,” “relayed,” “self-hosted,” and “decentralized” are not
synonyms for anonymous.

## Retention and lifecycle

Every retained category needs a versioned policy stating controller/operator,
purpose, fields, scope, creation event, maximum duration or renewal rule,
backup behavior, access roles, deletion authority, and post-expiry action. Do
not invent one universal duration for independent communities.

- Local content and encrypted search follow the user's device and room policy.
  Ephemeral events specify both local and remote limits and their copy risks.
- Delivery queues, prekeys, replay state, push hints, mailbox envelopes, and
  carrier wrappers use bounded TTLs. Carrier acceptance, mailbox persistence,
  recipient acknowledgment, and durable history are distinct states.
- Cooperative objects use bounded leases, audits, renewals, repair authority,
  and explicit stop-renewal. Caches and swarms have separate shorter TTL and do
  not establish durability.
- Logs and diagnostics are structured, bounded, and redacted. They never
  include private content, filenames, access/OAuth tokens, invite secrets,
  recovery codes, raw key material, wallet secrets, or unrestricted identifiers.
- Report evidence, moderator notes, advisories, appeals, and legal cases have
  purpose-specific access and expiry. A valid preservation hold may suspend
  otherwise eligible deletion only inside the responsible operator's scope.
- Import/API data follows the source-specific authorization, refresh,
  revocation, update, and deletion policy, which must be rechecked before use.
  An incomplete or non-forwardable source is labeled accordingly.
- Extensions and remote services declare retention in their manifests and
  install/consent UI. Once permitted egress sends data to a remote operator,
  the local sandbox cannot prove downstream deletion.
- Accounting, replay, reservation, audit, appeal, nullifier, and finality
  records may require longer one-use/fork-rejection retention or future
  anchor-proven compaction. Their identifiers must remain nonsemantic and their
  policy must explain why deletion cannot occur immediately.
- Wallet backups and future scoped disclosures are encrypted, generation-bound,
  revocable where the protocol permits, and accompanied by copy/stale-spend
  warnings. They are not stored as an identity-linked server balance.

## Telemetry, diagnostics, and logs

Telemetry and crash upload are off by default, locally inspectable before
submission, redacted, and self-hostable. Enabling one category does not enable
another. A future control surface must separate at least performance metrics,
crash diagnostics, connectivity diagnostics, cooperative-capacity measurements,
and optional product analytics, with destination and retention shown for each.

No telemetry or crash path receives native content, filenames, room/contact
identifiers, message text, invite secrets, tokens, recovery material, raw keys,
wallet secrets, plaintext task data, or full network addresses unless the user
deliberately creates a separately previewed support bundle that requires the
field. Support bundles must be editable, encrypted to the named recipient,
time-limited, case-bound, and never uploaded silently.

Aggregate performance and capacity claims must publish the workload and
measurement method while minimizing raw participant traces. Counts of users or
nodes are not privacy-safe evidence of independent capacity and do not prove
scale.

## Remote content and third parties

Native-room URLs, avatars, fonts, embeds, GIF search, link previews, and
analytics do not contact a third party before consent. Generate link previews
on an authorized endpoint and encrypt them to the room, or use an explicitly
chosen privacy relay that receives only the deliberately disclosed URL.

The secure client can omit common campaign and click identifiers from a
link preview or clipboard copy. It leaves unrecognized query fields, signed
queries and credentialed links intact. Other fields, paths and fragments
can still identify you. Check the preview target before choosing **Preview
from website**. Cleaning a link does not contact the site. Sending a draft
keeps the original URL unless you choose to edit it.

A YouTube link initially renders a safe local placeholder. Loading the official
player requires a local opt-in and a disclosure that YouTube/Google receives
required network, device, origin/client, and usage data. Click-to-load and a
reduced-contact hostname must not be described as “no tracking.” Watch-party
state does not proxy or restream media; every participant chooses whether to
load the provider. The development desktop skips the separate metadata
request. The player handles playback restrictions. If it cannot play the
video, the link remains available.

On the development Linux desktop, **Play video** runs the installed `yt-dlp`
without your browser cookies or saved downloader configuration. YouTube
receives your IP address and the video ID. Wobbegong discards the temporary
copy on unload. **Download video** saves a regular file outside the encrypted
vault. Locking Wobbegong leaves saved files in place. Other viewers receive
no copy through playback sync. **Attach to DM** encrypts the fetched video
as a draft attachment. Press **Send** to share it with that contact.

Imports use official APIs, user-requested exports, or open protocols—never
stolen credentials, scraping, or client impersonation. Show accounts, rooms,
date range, fields, media, expected size, API calls, destination, known
omissions, source retention, and authorization before reading. Default to an
encrypted personal import vault; copying into a shared room is a separate
disclosure.

## User privacy controls

The future client must give people understandable controls for:

- public alias/discovery versus scoped pseudonyms and exact-handle lookup;
- verified contact/device state, history sharing, device revocation, key
  rotation, recovery method, and `Local-first` versus `Remote-guarded` custody;
- route preset, per-contact direct-IP consent, strict no-clearnet policy, and
  multipath bandwidth/correlation tradeoffs;
- local encrypted history/search, room retention, ephemeral events, export,
  delete-for-me, authorized retraction, and remote deletion requests;
- generic versus E2EE rich notifications and each push provider dependency;
- per-event location sharing and separately opt-in rich presence, party/session
  invitations, game-block synchronization, and spatial-audio hooks; these do not
  upload a process list or infer ongoing location consent by default;
- remote media/provider contact, URL previews, GIF search, analytics,
  transcription, recording, publishing, and each decrypting bot/service;
- extension permissions, destination, retention, update diffs, token revocation,
  pause, rollback, and “view as bot”;
- exact report evidence and context before submission;
- contribution per role, limits and device conditions, usage, privacy profile,
  pause, drain, and deletion/lease consequences;
- compute job plaintext recipients, operator/region/count policy, selected data,
  egress and checkpoint retention; and
- future wallet backup state, one-time destinations, private quote/bid metadata,
  and narrowly scoped disclosures.

Accessibility is part of consent: the same disclosures and controls must work
with keyboard and screen-reader paths, not only visual badges.

## Deletion and its limits

Deletion is scoped authorization, not a global command. Distinguish:

- `delete for me`: removes eligible local copies/indexes and cannot tombstone
  shared history or stop another person's lease;
- room-authorized retraction or retention expiry;
- object-owner stop-renewal and capability revocation;
- an operator deleting data or a shard it controls;
- a remote deletion request and a peer's acknowledgment; and
- a valid preservation requirement inside one operator's controlled scope.

When authorized, an honest implementation deletes eligible controlled
plaintext, caches, indexes, envelopes and keys; commits the appropriate
tombstone/rekey; stops advertising, serving, auditing, repairing and renewing;
expires capabilities/leases; requests known-host garbage collection; and shows
one of `local`, `remote requested`, `remote acknowledged`, `expiry pending`, or
`remote unknown` as applicable.

`Remote acknowledged` is only a peer's claim. Crypto-shredding, a tombstone,
stop-renewal, a provider receipt, or deletion from project-controlled storage
cannot prove erasure from recipient devices, screenshots, recordings, exports,
hostile hosts, independent providers, external platforms, caches, or backups.
A preservation hold must be segregated, encrypted, narrowly authorized,
audited, reviewed, expired, and shown as preserved—not erased.

## Capacity-market privacy

The accepted future direction is one mandatory-shielded fixed-supply token per
opt-in capacity federation. The settlement ledger contains only commitments,
confidential value transitions, one-use nullifiers, contract/proof-policy
commitments, aggregate tax/settlement state, roots, and finality evidence.
Messages, rooms, contacts, moderation, object locators, personal storage-match
state, plaintext bids, provider locations, and task payloads stay off-ledger.

The first eligible profile has no transparent-address fallback and no
federation-wide view key. Scoped disclosure packages reveal only deliberately
selected job, treasury, tax, proof, or settlement facts to named recipients.
Threshold-encrypted batched bids may protect losing values under their stated
quorum and batch assumptions, but small cohorts, rare resources, selected
providers, network timing, job compatibility, and authorized task plaintext
remain correlatable.

Uniform private reclamation is not implemented by ordinary Zcash/Monero-style
notes. The position-visible M0 recycling crate exposes pseudonymous owners and
draw effects to its coordinator and uses injected randomness. It is a valueless
model oracle, never a privacy fallback. The first future shielded profile queues
an empty-pool reward until a separately reviewed live-set/forced-selection
construction has two implementations, independent review, and measured wallet
scalability.

Personal 1:1 storage matching never enters this ledger, becomes transferable,
or gains anonymity by being called a token. A wallet balance is only a
best-effort ability to bid, not stored physical capacity or guaranteed service.

## Current implementation boundary and moratoria

The Linux messaging client uses an encrypted local vault and can search
saved DMs after unlock. The separate resource, matching, work, clearing,
economics, mint and recycling experiments use valueless local fixtures.
There is no production recovery service, shielded wallet, public market
or production compute network.

Two independent moratoria remain active:

- the **crypto-economic moratorium** prohibits a live/value-bearing token,
  wallet, reward, validator network, auction, bridge, cash path, slashing
  contract, or public market; and
- the **workload-safety moratorium** prohibits external anonymous job intake,
  requester-supplied/arbitrary code, private AI work, and training/fine-tuning.

Privacy research, specifications, synthetic valueless fixtures, deterministic
simulations, and isolated reviewed-library experiments do not lift either gate.
A later ADR must name the exact capability and completed review evidence.

## Privacy verification gates

Before a release makes a privacy claim, it must:

1. publish the actual role/data-flow inventory for every deployment mode and
   compare packet captures, service databases, object stores, backups, logs,
   push traffic, TURN/SFU traffic, adapters, and external providers against it;
2. prove canaries from native content, filenames, previews, captions, reactions,
   transcripts, files and semantic relationships do not enter non-endpoint
   artifacts outside an explicit user-authorized disclosure;
3. test identifier unlinkability, route downgrade, direct-IP consent, generic
   push fallback, remote-content blocking, telemetry-off behavior, log
   redaction, local search, report preview, and decrypting-service rekey/consent;
4. exercise export, local deletion, remote request/acknowledgment, expired
   leases, hostile retained copies, preservation, provider lifecycle changes,
   and every displayed deletion state;
5. verify contributor consent never broadens across join/update/restart and
   pause/drain leaves no undisclosed background role or resource use;
6. publish residual metadata, small-cohort, selected-provider, endpoint,
   recipient, platform, and traffic-analysis limitations; and
7. obtain independent protocol/implementation and privacy/operations review
   before claiming production confidentiality, anonymity, unlinkability, or
   shielded-market privacy.
