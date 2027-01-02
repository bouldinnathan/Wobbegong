# Voice, video, and screen sharing

Wobbegong intends to support low-latency voice, video, push-to-talk, screen
sharing, and consented recording/transcription while keeping media content
encrypted from TURN servers, SFUs, carriers, and ordinary homeservers.

The Wobbegong Secure prototype supports encrypted attachment playback, voice
and browser screen sharing. The reviewed WebRTC, TURN/SFU, native camera
capture and measured latency work described below is still planned.

## Private-alpha feature order — 2026-10-18

The [delivery plan](PRIVATE_ALPHA_PLAN.md) starts with accounts and encrypted
text DMs. Static images, GIFs, uploaded video, link previews and the rest of the
[media roadmap](ROADMAP.md#media-reuse-and-provider-contact) follow.
Uploaded video playback is a separate milestone from real-time camera/video
capture. Every feature retains its encryption, resource, consent and admission
requirements; accepting the order implements none of them.

For embeds, keep the existing provider-neutral and click-to-contact contract.
Playback does not imply an archival download. Uploaded media and permitted
sources may use explicitly bounded encrypted caches; provider media needs its
own current permissions and policy review. A private/deleted/unreachable YouTube
video must be represented honestly when no permitted cached copy is available.
The [YouTube profile](#youtube-profile) governs the official player. The
development desktop also supports an independent [file player](#hosted-media-provider-adapters).

## Reusable encrypted attachments

The prototype can reuse an attachment reference within its original DM. A
preview can use memory only, with an option to keep newly fetched ciphertext
on the device. An uploaded original, any existing ciphertext, and an explicit
decrypted export have separate lifetimes.

Recipients can reopen or save a file. Wobbegong currently offers no view-once
or timed access to attachments. Opening a file for the session controls this
device’s cache. A read receipt or an expired relay copy cannot erase a file
someone already saved.

### Download an original image

In a desktop or paired browser, open the image and choose **Save Decrypted
File** on its card or **Save Decrypted Image** in the enlarged view. The
download uses the original bytes. A name with a path or a misleading
extension is replaced with a safe suggestion.

In the Android development app, tap **Download original** on a GIF, JPEG,
PNG or WebP attachment up to 64 MiB. Choose a destination in Android's
picker. Unlock Wobbegong again, return to the same attachment and tap
**Download original** again. Confirm **Save image** and stay in the app
until saving finishes. You can do this without opening the preview.
Animated GIFs keep their frames. The app may fetch the complete original
from permitted routers and use mobile data.

The exported file is **readable outside the vault**. A file provider may
sync it. Cancelling or losing access during a write can leave an empty
or partial file. Choose **Keep offline** for an encrypted app copy.

### Download an original video

In the desktop or paired browser, choose **Download original** on an uploaded
video. Check the size on the card first. This may fetch the entire file from
connected routers. The browser saves the verified, unmodified bytes as an
**unencrypted file outside Wobbegong**. A misleading or unsafe filename is
replaced with a safe name. If the browser blocks a download, use the same
button again to reuse the verified copy for this session.

Choose **Cancel download** before the transfer finishes, change conversations
or lock the vault to stop the pending export. Once the browser has the file,
manage it in your downloads folder. Locking Wobbegong cannot remove it.
Downloading does not turn on offline saving. An existing **Save as you watch**
choice can still finish when all parts arrive.

In the **Android development build**, tap **Download original** on an uploaded
MP4, WebM, Ogg, MOV, M4V or MKV video up to 64 MiB. Choose a destination in the Android file
picker. Wobbegong locks while you are away. Unlock it, return to that same
video, tap **Download original** again and confirm **Save video**. Keep the
app open until it finishes. The app verifies video parts as it writes the
original bytes. **Cancel download** or leaving the app stops the write.
Some providers may sync a readable copy or leave an empty or partial file
after cancellation. Use **Keep offline** instead to keep a private copy
in Wobbegong where available. This flow does not download external embeds.

### Open and reuse attachments

Images, GIFs, and audio preview automatically only when a verified copy is
already on the device. Choose **Open for this session** or **Open and keep
offline** to fetch from an available relay when needed. The offline option
saves the encrypted copy within your local quota. You can highlight it in
**Account and Vault**. Choose **Keep offline** to save a file you already
opened for the session. For smaller files opened from a relay, the app can reuse
verified ciphertext from its shared 8 MiB session cache when saving. The
cache is cleared when the vault locks. Playback and full-file downloads skip
chunks that fail authentication and try another available local or connected
relay copy. **Keep offline** verifies the complete ciphertext and its
recorded digest before replacing a damaged disk copy. A repair can reuse
the quota charged to that copy. If the replacement needs more space than
is available, the repaired bytes can still play for the session.

Choose **Share to another DM** on a saved attachment, then select an existing
contact and confirm you have permission to share the file. Wobbegong verifies
the available encrypted copy on this device or a connected relay. It encrypts
the file with a fresh key for the selected DM and queues it there. The filename
and any stored source attribution travel with the new copy. This path uses the
existing encrypted bytes without contacting the original provider. Wobbegong
reserves enough local quota for the complete new copy before reading the
source. If the copy cannot fit, it leaves existing copies in place. A failed
transfer releases its reservation. The send stays queued until the recipient
confirms delivery, even when a relay has already stored the encrypted file.

An attachment reference includes its decryption key. When you send, the
daemon checks your local message history. If the key or encrypted file ID
matches an undeleted message in another conversation, it rejects the send
with HTTP 403 (`attachment_audience_mismatch`). Use **Share to another DM**
to make a fresh copy when you have permission. This local check cannot stop
recipients from saving the file.

Headless clients can use
`wbg media share-to-dm MESSAGE_ID ATTACHMENT_INDEX CONTACT_ID --consent`.
The attachment index starts at zero.

### Avoid duplicate sends

The API names `send-once` and `share-to-dm-once` refer to duplicate-send
protection. When the browser has a send ID and loses the response, it can
retry the unchanged draft or the same share in the open dialog. Keep the
same recipient. The daemon returns the saved message if it already queued
that operation, even after a daemon restart. A changed request with the same
ID or a deleted operation is rejected.

If the browser tells you to check the conversation, do so before sending
again. Older daemons can lack duplicate protection. Closing a share dialog,
reloading the page or locking the vault can discard the browser’s retry ID.
Use **Retry delivery** for a message already in the conversation.

On the CLI, generate one ID before sharing.

```sh
wbg_share_id=$(wbg dm new-send-id)
```

Keep that ID and repeat only the share command if the response is lost.

```sh
wbg media share-to-dm MESSAGE_ID ATTACHMENT_INDEX CONTACT_ID --consent \
  --operation-id "$wbg_share_id"
```

Use a fresh ID for an intentional new share. A response with
`"replayed": true` shows the original message and performs no new relay
copy or attachment fetch. Use **Check relay copies** for current availability.

### Encrypted media storage

The default local quota is 256 MiB of encrypted block payloads. Database
overhead and other vault data also use disk space. At the quota, new uploads
and offline copies need space. Available relay copies can still be
opened for the session. A local quota failure offers **Manage local copies**.
If a lower cap leaves existing storage above the limit, **Account and Vault**
shows how far over it is. Existing copies remain readable. `wbg status`
reports the excess as `over_quota_bytes`, excluding active reservations.
The **Keep offline** action in the saved video and GIF pickers checks and
holds the additional quota before it fetches missing bytes from a relay.
If the copy cannot fit, free space and retry. Playback can still open it
for the current session.
**Account and Vault** shows how much space is reserved for active attachment
copies. Headless operators can see the same number in `wbg status` while a
reservation is active.

**Save as you watch** reserves room for the missing encrypted bytes when
possible. A matching full download can use that reservation. Cancel the
save, delete the message or lock the vault to release it. A restart clears
this temporary save and its reservation. Completed offline copies and
message history stay in place. Playback can continue if the copy cannot fit.

### Resume an offline save

Choose **Queue offline save** on a DM attachment to keep downloading after
you close the player. Open **Account and Vault → Offline saves** to see each
file, its progress and any problem. Up to 32 entries can be listed, including
completed ones. Selecting the same attachment twice creates one job. One
transfer runs at a time. A missing source lets the next file take its turn.

Locking pauses the queue. After a restart, unlock the same vault to resume.
Wobbegong rechecks the parts already here and requests missing parts from
connected routers. Encrypted partial copies count toward your media quota
as they arrive. Only the fully verified file is available offline. Each
queued attachment can contain up to 64 MiB of encrypted data.

- **Cancel save** removes the unfinished parts for that job. It leaves
  complete local files and independent router copies alone.
- If the quota or disk fills up, free space and choose **Retry**. Unavailable
  router copies retry automatically while connected.
- **Dismiss** removes a completed entry. Use **Manage local copies** to
  delete the file from this device.

When Wobbegong reaches its media limit, remove an unneeded local copy or
raise the limit. If the device reports a full disk, free space on that
device before retrying. Raising the media limit cannot create disk space.

Use that action or open **Vault → Manage local copies** to see saved
attachments and their encrypted sizes. A copy marked **Damaged copy** still
uses quota and can be removed from this device. To find a file by name, enter
part of its filename and choose **Search copies**. The search includes
older messages and ignores capitalization for ASCII letters. Clear the field
and search again to see all local copies. Each page looks past recent
references without saved bytes and repeated references to the same copy.
Use **Older messages** to continue through earlier attachments when available.

On a DM file in development builds, expand **Check before removal** and
choose a connected router. Only **Verify full copy** starts a
[full read](#verify-a-full-relay-copy). The result shows when the check
finished. A failed check leaves the local file in place. Keep the file
until you have another copy you trust.

Choose **Remove local copy** and confirm to free the
local bytes. Other messages using the same file lose their offline copy on
this device. Relay copies keep their own retention policy.

### Offer a smaller video in a DM

In a development build, attach two versions from your device to the same
DM draft. For example, attach the original MP4 and a smaller WebM you
made for a phone. Both need a format that supports playback in parts.
Under the smaller file, change **Keep as a separate video** to **Pair
with** the original. Check both names and sizes, then send. Removing
either file cancels the pairing. Wobbegong does not convert the files or
compare the footage. Both uploads use their own storage and router quota.

The recipient can choose **Play smaller version** on the original’s card.
Playback reads only the selected version. If it fails, Wobbegong won’t
switch to the larger file. Normal save-as-you-watch settings apply to
the selected video. To download, keep, share or seed a particular file,
use that file’s own card. Reusing just one version in a new message
doesn’t send its partner. Older apps show two independent attachments.

In the player, **Switch to smaller version** and **Switch to original**
show how much data the other file contains. Switching keeps your position,
playback speed and pause state when possible. It ends sync with the previous
video and leaves existing offline saves alone. A switch can use mobile data,
but it won’t start an offline save. Reopen the message if its files changed.

While streaming the original, you can also choose **Switch to the smaller
version if playback stalls for 3 seconds**. This lasts for one viewing.
Wobbegong waits for playback to stop advancing with too little data
buffered. Pausing, seeking or leaving the player in the background
won’t trigger a switch. The option turns off when you sync playback or
save as you watch. It never switches back to the larger file automatically.

Open **Playback details** to see resolution and, when the browser
provides them, total and dropped frames. These readings stay on your
device and clear when you close or switch the video. They can help
compare versions but cannot confirm hardware acceleration.

Pairing is for direct uploads. Provider imports and saved references
remain separate. A sender may pair different footage, so check the
original before relying on an excerpt.

### Video transfer and playback

In development builds, Wobbegong asks the browser locally whether it
recognizes the attachment's video type. A warning leaves you free to try
playback. A recognized container can still use an unsupported codec.
MP4, WebM and Ogg support playback in parts. Development builds also
support MOV (`video/quicktime`), M4V (`video/x-m4v`) and MKV
(`video/matroska` or `video/x-matroska`) for uploaded originals.
Wobbegong uses the declared media type. Renaming a file cannot enable
streaming. Playback depends on the browser and device. Wobbegong does
not convert the original or select a lower bitrate. The browser may
still request the entire file during playback.

Other video types require the whole file before playback. The buttons
show the file size when known. **Open full video for this session** keeps
the copy temporary. **Open full video and keep offline** also requests
an encrypted copy on this device. Reading the message starts neither action.

The streaming player checks this device for a saved copy and any
parts cached during the current session. The check sends no request to a
relay or provider. Playback can fetch missing parts from connected relays.
The player reads up to three requested parts at once and returns them in
order. Overlapping requests share verified parts. If a router stalls for
650 ms, a second eligible router can receive the same request. The first
authenticated copy wins. A busy source or a timeout can be retried.
Source preferences expire after 30 seconds and disappear on lock.
When permitted sources have the same recent performance, development
builds try another host before a second port on the first one. Both
ports remain available if the other sources fail. This choice uses
advertised addresses and makes no extra DNS requests.

When Android [pauses optional transfers](../clients/wobbegong-android/README.md#limit-storage-and-transfers),
development builds reduce each video range to one part at a time as
outstanding reads finish. A slow reply alone no longer starts another
download of the same part. A missing, damaged or timed-out part can
still be retried from an approved source. This can delay playback and
does not cap the total bytes requested by the player.

Closing the stream, including when a seek cancels the previous range,
stops outstanding reads for that stream. The app checks access again
before writing each part. A router may already have received a cancelled
request. A repair limited to one source stays limited to that source.

If playback stops advancing for three seconds, **Retry stream** reopens
the same attachment and restores the playback position, speed and playing
or paused state. A brief interruption clears on its own. In the saved
video picker, **Retry playback** on a local copy reads only this device.

If a stream fails, look for the last known position in the error message.
Even if the browser resets to zero, retrying or opening the full file
when offered restores the previous position and speed. A paused video
stays paused. Wobbegong remembers the position only while the player is
open and does not send the reset to anyone following your playback.

A decoding error can indicate an unsupported codec or a damaged file.
Changing routers may not help. If the browser cannot tell a missing source
from an unsupported format, you can retry the same stream. This can help
if the router went offline before the first video data arrived. **Fetch
full file** is a separate action that shows the file size. A local-only
preview stays local. The app never switches to a full-file download on its own.

Once the complete file opens, the player uses its verified browser copy
and resumes at the current position. That copy stays playable for the session
if there is too little storage to save it. Use **Keep offline** on the opened
video or in **Watch together** to try saving it within your quota.
For shared DM attachments, playback speed follows the host from 0.25× to 4×
when the browser supports the selected speed. Late followers catch up at the
shared speed. If the host buffers or seeks, followers hold at the reported
position until the host resumes. Switching to the complete local copy
preserves speed along with playback position.

Choose **Save as you watch** on a DM video card or in the player to keep
the authenticated parts it plays. Wobbegong saves a verified offline copy when
all parts are available and fit the quota. You can seek and replay available
parts while saving. If you skip part of the video, use **Keep offline** to fetch the
remaining parts. One video of up to 64 MiB of ciphertext can be staged per
unlocked vault. You can resume a partially staged video after closing the
player or choose **Cancel save as you watch** to stop. Locking the vault
discards the stage. If the quota is full, the staged copy can still play
for the session. After freeing space, choose **Retry saving offline** to save
the complete stage from the host's cache without downloading the video again
or changing the playback position.
If the range player fails, **Fetch full file** also completes an active
**Save as you watch** job with the verified bytes. The player can continue
using the full file while you free space and retry the staged save.

In **Account and Vault**, enable **Automatically save DM videos as I watch**
to start saving when you stream a supported attachment from a DM or
from the video picker. In development builds after v0.1.4 the preference
starts off separately for each vault in this browser. If you enabled it
on an older build, turn it on again for each vault where you want it.
Opening a work vault at the same browser address as a personal one
does not carry over permission to save. Manual saves remain available.

Already saved videos play from their existing copy. If another video has an
active save, playback continues for the session and the first save keeps its
progress. Choose **Cancel save as you watch** for an individual video. Turn off
the preference to stop starting new saves. The same quota and retry controls
apply.

Choose **Check relay copies** on an attachment card, or in the video player
when the device lacks a complete copy. Connected relays report complete,
incomplete, expired, or missing copies. Older or unresponsive relays may show
as unchecked. The action sends the opaque replica handle and expected
encrypted length. It downloads no file and makes no provider request.
A relay reports availability. Opening the file verifies the downloaded data.

Development builds after v0.1.4 also show the earliest expiry reported for
a complete copy and each router's stated date. A blank or unknown date gives
no guarantee of retention. Router clocks can differ, and a copy can disappear
early. **Check relay copies** never renews a copy. Save a local copy before
the deadline. In a DM you can also use **Relay copy** to place another copy
on a different router. Check again to see what that router retained.

The same check is available in the terminal.

```sh
wbg media check-relays MESSAGE_ID ATTACHMENT_INDEX --details
```

The optional `earliest_relay_expiry_ms` and each complete router's optional
`expires_at_ms` are Unix times in milliseconds. Expired, incomplete, missing
and unchecked copies have no future deadline in this report.

For a direct conversation, open **Inspector → Security** and set **Relay
copy goal for this DM**. Use 1–32 copies and choose **Save goal**, or set
0 to clear it. This preference lives in your encrypted vault. It leaves
upload limits, destinations and repair schedules unchanged. Saving it
never contacts a relay.

Choose **Check relay copies** on a file to compare the reports with your
goal. If one of three requested copies is reported complete and another
router is unreachable, the card shows **1 of 3** and **1 unchecked**.
The count excludes this device, incomplete copies and repeated addresses
for the same router key. Different keys can share an operator or disk.
Development builds warn when two complete copies use the same host
address, even on different ports. Losing that host or its network can
make both copies unreachable. Check with the operators before relying on
them for recovery. Different addresses can also share a disk or a network.
When checking availability, the client tries one port per advertised host
before repeat ports. Four stalled ports on one host can otherwise use the
entire three-second window. An unchecked router may still have a copy.
The timestamp and count describe the last check. Development builds
show a separate warning if any router that reported a complete copy
disconnects. Reconnecting with the same key at a new address clears
that router’s warning. This sends no file request. A reconnected router
could have lost the file, so check again after a repair or network
change. Use **Relay copy** to choose another destination.

**Router winding down** means the operator was preparing to stop taking
work when you last checked. That router still reported a complete copy.
It may remove the copy before the displayed expiry. For a DM, use
**Keep offline** or [copy between relays](#copy-between-relays) while
you can still read it. For a channel file, save a local copy. Checking
alone never downloads or moves a file. Older routers may give no warning,
and any router can stop without notice.

In development builds, the browser also compares the last detailed DM
attachment report by router key with your [current choices for new
uploads](#choose-where-new-dm-files-go). Suppose you select A and B with
a goal of two. If A and C report complete copies, you have **2 of 2**
overall and **1 of 2** on selected routers. C counts toward the goal even
though it’s outside your selection. If B has no report, its copy may
still exist. The comparison cannot verify independent storage and has no
effect on billing.

In development builds after v0.1.4, expand **Estimate relay storage** on
the checked DM attachment. A 19-byte encrypted file with a three-copy goal
needs 57 bytes for the payloads. If one relay reports a complete copy, two
more full copies would take 38 bytes. The default 10% reserve adds 6 bytes
to the goal, rounded up once, for a total of 63 bytes.

Try a different whole percentage from 0 to 100. This changes only that
estimate while the report is in memory. It makes no router request. The
calculation includes encryption tags and excludes disk and database
overhead. A partial copy may already use space. Repeated references to the
same file can use the same copy, so avoid adding their estimates together.
No capacity or credit is granted. Detailed DM checks expose the encrypted
size of one copy as `ciphertext_bytes` in the terminal.

### Estimate storage for one or all DMs

In development builds, open a DM and choose **Inspector → Security**.
Enter 1–32 under **Relay copy goal for this DM**. Choose **This DM** or
**All saved DMs**, then select **Estimate this DM** or **Estimate all DMs**.
The preview uses that copy count for every included file without changing
any saved settings. The reserve defaults to 10% and accepts whole
percentages from 0 to 100.

To try three copies across all saved DMs from the terminal, run

```sh
wbg media estimate-dms --copies 3 --disk
```

To use different goals in different conversations, select **All saved
DMs using saved goals**. Set **Copies for DMs without a goal** to the
fallback count you want. This defaults to one. Only saved goals count.
For example, if you typed a new goal above, use **Save goal** first if
you want it included. To use saved goals and a one-copy fallback from
the terminal, run

```sh
wbg media estimate-dms --saved-goals --copies 1 --disk
```

If the same encrypted file appears in two DMs that call for three copies
and one copy, the estimate budgets three copies in total for that file.
An additional file in the second DM needs one more copy. The estimate
adds the reserve once per estimate. In terminal output,
`planned_copies` counts individual copies across all distinct files and
`saved_goal_references` counts references with a saved goal. Other
references use `fallback_copies`.

For just one conversation, replace `CONTACT_ID` with the contact's ID.
All three commands accept the optional reserve percentage.

```sh
wbg media estimate-dm CONTACT_ID --copies 3 --reserve-percent 20 --disk
```

Reusing a GIF in the same DM counts once. **Share to another DM** protects
the new audience with fresh encryption, so it counts as a separate file.
If the same encrypted payload already appears in multiple chats, the
combined estimate counts it once.
For example, four references to two files totaling 131,097 bytes plus 64
bytes of encryption tags need 131,161 bytes per copy. Three copies plus a
10% reserve take 432,832 bytes, rounding the reserve up once.

The browser and `--disk` also show how much room the replicas could need
in router databases. Use **one** of the following totals.

- `total_bytes` covers encrypted payloads and reserve. Omit `--disk` for
  the original payload-only response.
- `disk.total_bytes` includes those payloads, estimated database overhead
  and a reserve calculated on the full database size. Small files can use
  much more space than their payloads suggest.

The database model packs chunks, expiry records and indexes into SQLite
pages, using this device's page size or 4 KiB when unknown. Two files can
share pages on the same router. Two copies of one file use different
routers. Separate destinations, fragmentation, journals, shared database
structures and filesystem overhead can change the actual cost.

`disk.local_store` separately measures the current profile's entire media
database, including reusable pages. It can be unavailable. This number
includes files outside the selected DM and need not grow by the amount
of the estimate. The preview works locally. It does not check availability,
contact routers, upload files, allocate space or award credit.

Only the newest 4,096 saved attachment references in the chosen scope
count. Larger results are marked partial. Deleted messages and removed
contacts are excluded. Blocking a contact keeps the saved history in scope.

### Choose where new DM files go

In development builds, open the conversation and choose **Inspector →
Security → Where new files go**. Choose a setting and select **Save upload
settings** before attaching a file.

- **Use device defaults** starts with the primary router when eligible.
  If a device limit leaves room for only some routers, Wobbegong first
  avoids repeating a [storage group](#group-routers-that-could-go-offline-together)
  you marked. Among otherwise equal choices, it tries
  one port per host address before choosing a second port on the same
  host. For example, with two attempts and three eligible routers, it
  prefers one at `office.example:19410` and one at `home.example:19410`
  over two ports at `office.example`. This comparison uses the existing
  addresses without extra network lookups.
- **Only selected routers** lets you choose up to 32 connected routers
  in priority order. Uncheck and recheck one to put it last. With a
  device limit of one, the first eligible choice gets the single attempt.
  You can still choose two routers at one address. The app warns about
  the shared host and keeps the order you picked.
  If none is eligible, the upload stays local. A router with a new key
  at the same address needs a new selection.
- **This device only** skips automatic uploads for this DM. Your contact
  may be unable to retrieve the file.

The encrypted vault remembers the keys across restarts. Device limits,
mobile restrictions and per-router upload blocks still apply. Changing
the selection updates the comparison without contacting routers.

#### Keep new copies apart

In **Where new files go**, turn on **Separate copies** to skip a router
when its host address or assigned [storage group](#group-routers-that-could-go-offline-together)
has already been used for this upload. The button saves this rule
immediately for the current DM. Save any changes to the router list
separately. The rule starts off.

For example, if your first two choices are on the same computer, the
second is skipped. A third choice on another host in another group can
get the next attempt. Without a third choice, you may end up with one
copy. The app never adds an unselected destination to fill a gap.
Unlabelled routers are compared by host address. Assign the same group
to routers that could fail together, including separate addresses under
one operator. Different addresses and labels cannot prove independence.

**Check relay copies** shows how many complete copies meet this rule
alongside the total reported complete. The check counts existing copies
even on routers you no longer select for new uploads. It processes reports
in address and key order and skips repeated hosts and groups. After a
settings change, check again to update the comparison. Old copies and
manual repairs stay where they are.

From the terminal, use the contact ID from `wbg contacts list`. Replace
`CONTACT_ID` below. Use `off` in place of `on` to remove the rule.

```sh
wbg contacts separate-copies CONTACT_ID on
```

Placement applies when you prepare a new attachment, including a new
copy from a different DM or an imported file. Even **This device only**
leaves earlier drafts, existing router copies and same-chat references
alone. Changing a choice can interrupt an upload between chunks. A chunk
already sent can still arrive.
Manual copies, scheduled repairs and temporary sharing have their own
permissions. Other people may keep or share files they have received.

Clients calling `POST /api/v1/media/upload` should include the destination
`contact_id` for a DM or `channel_id` for a Space, never both. If any DM
has an explicit placement or requires separate copies, unscoped uploads
from older clients stay local.
An upload with `selected_router_count` reports how many keys were selected
before applying connection and device limits. Check `replicas_stored` for
the number of complete copies acknowledged.

For a DM with separation enabled, pass `include_separation: true` on
attachment and video relay checks. Otherwise the check returns a conflict
to prevent older clients showing a goal as met from the raw count alone.
Compare `separated_complete` with `separated_copy_goal` when present.
Use the count only for the returned `placement_revision`. The `complete`
field still counts all complete reports.

### Group routers that could go offline together

In a development build, open **Mesh and routers → Group routers that
could go offline together**. Choose a connected router, enter a number
from 1 to 32 and select **Save group**. Give routers the same number if
they share an operator, storage device or power supply. Use 0 to clear a
label. You can edit or clear a saved label even when that router is offline.
Label changes affect future choices. For a DM with **Separate copies**
on, changing a label can stop a transfer between parts to prevent a
stale upload. Otherwise an upload keeps its original destinations.
To stop sending new parts to a particular router, change its upload
permissions.

Suppose your home router and your NAS are in group 1 and a friend's router
is in group 2. With your home router first and a limit of two, automatic
uploads try the friend's router before the NAS. An ungrouped router is
also eligible before a repeated group. If only group 1 is available,
both home devices can still receive copies unless **Separate copies**
is on. An explicit DM selection
always keeps the order you chose. To exclude a router, use the
[upload controls](#stop-uploads-to-a-router).

Availability checks use the same preference. If four addresses in one
group stop answering, a router in another group can still answer before
the check times out. Playback and recovery prefer another group when
sources have equal recent read results and availability reports. They
keep every permitted fallback. A check of a specific router still uses
only that router.

The encrypted vault stores up to 128 labels by router key. A label applies
across conversations in this vault. It follows a key to a new address.
Label changes can interrupt a DM upload in progress. They make no network
request and leave existing copies and scheduled repairs in place.
Detailed reports warn when two complete copies share a group. Group numbers
are your own notes. They cannot prove separate ownership or storage.

### How partial transfers resume

When a router reports a partial copy, it can include a compact map of the
encrypted parts it still has. Queued saves use recent reports to request
the scarcest missing parts first. These reports are hints. The client still
tries other permitted sources and verifies each part before keeping it.
When one part is missing, the queue can save later parts and revisit gaps.
After a restart it rechecks the saved parts and fetches only missing or
damaged ones. The final check always uses the original file order.

The maps expire after 30 seconds and are cleared on lock. A queued save
does not issue extra availability probes or advertise your partial download.

New senders include the ordered BLAKE3 digests of the encrypted parts with
part zero. A compatible router checks the first part, reserves space for
the whole copy and keeps that list fixed for the transfer. Its reply lets
the sender send the tail early and fill the middle in order. A router
rejects a changed list, a wrong part or a changed length. Repeating an
identical part uses no extra quota and does not extend the 30-second idle
deadline. Older peers keep sending and receiving in sequence.

Until the last gap is filled, other clients cannot probe or fetch any
staged bytes. The router checks disk space again and commits the complete
copy in order. For a negotiated transfer the sender counts a copy only
after a commit acknowledgment. The digest list checks consistency with
the sender's offer. It does not identify the original author or prove
future availability. Recipients still authenticate each part and verify
the complete attachment.

The last check lists each relay by address and shortened pinned key. The
same report labels the source and destination choices under **Relay copy**.
On the CLI, add `--details` to list the full connected relay specs alongside
the availability reports.

```sh
wbg media check-relays MESSAGE_ID ATTACHMENT_INDEX --details
```

Choose **Review unused copies** to see the bytes available to reclaim from
tracked attachments with no saved message. Choose **Remove reviewed copies**
to reclaim that batch. Picked, pasted, and dropped files belong to the
conversation where you added them. If an upload finishes while you are in
another conversation, its copy goes to **Review unused copies**. Removing a
staged attachment from the composer also makes the unused copy reviewable.
Copies still in a draft stay protected until the vault locks, and standalone
uploads from past sessions can appear in the review. Keep the original files
you still need.
The review can also include damaged copies with a recorded attachment role.
Copies referenced by saved messages and queued sends,
opaque relay replicas, and Space history stay protected. Older blocks
without a recorded storage role can still count toward the quota.

On a headless host, select the same vault as the running daemon. Unlock it,
then run these commands to check quota usage, list saved copies, and preview
unused bytes. If `wbg` is outside your shell's path, use
`"$HOME/.local/bin/wbg"` for a source install or
`"$HOME/.local/wobbegong-secure-private/bin/wbg"` for the Linux test archive.

```sh
wbg status
wbg media list-local
wbg media list-local --filename 'clip'
wbg media cleanup-preview
```

If `list-local` returns a `next` object, pass its `row_id` and `index` as
`--after ROW_ID:INDEX` with the same filename filter to list the next page.
A damaged local copy has `"damaged": true` and its charged `stored_bytes`.

In the browser, open **Search** or press **Ctrl+K**, then select **Find
attachments**. Use **All DM conversations** to search across contacts, or
choose one conversation. Enter part of a filename or leave the field blank
to see the latest files. Use **Older saved matches** to continue. Select a
result to jump to the exact attachment and choose how to open or keep it.
Search reads saved metadata, including files whose bytes are missing from
this device.

On the CLI, list saved DM attachments across contacts or get a contact ID
from `wbg contacts list` to narrow the search. The list makes no relay
request and shows no media keys, content digests, or message text.

```sh
wbg media list --filename 'clip'
wbg media list CONTACT_ID
wbg media list CONTACT_ID --filename 'clip'
```

The filename filter matches a substring and ignores capitalization for ASCII
letters. Results come newest saved message first, up to 24 references at a
time. Use the `next` cursor with `--after ROW_ID:INDEX` and the same filename
filter for the next page. Use the returned `message_id` and `attachment_index`
with the commands below. Every message using a removed file loses its offline
copy on this device.

```sh
wbg media check-relays MESSAGE_ID ATTACHMENT_INDEX
wbg media keep-offline MESSAGE_ID ATTACHMENT_INDEX --consent
wbg media remove-local MESSAGE_ID ATTACHMENT_INDEX --consent
```

**Keep offline** reuses verified local or session data and fetches any
missing parts from connected relays. After verifying the complete file, it
saves an encrypted copy within the vault's quota. The command reports
`{"available_offline":true}` whether the complete copy was already on disk
or was just saved. It returns an error if the data is unavailable or the
copy cannot fit. It writes no decrypted file and makes no provider request.

Use the same message ID and attachment index to export a decrypted file.
Choose a new destination in a directory you trust. The export is outside
the vault and has owner-only permissions on Unix.

```sh
wbg media export MESSAGE_ID ATTACHMENT_INDEX --output 'attachment.webm'
```

The command uses a complete copy on this device or in the current session
cache. Add `--from-relays` to fetch missing parts from connected relays.
The export uses no original provider and leaves the vault's offline storage
unchanged. It refuses to replace an existing file and prints only the byte
count and success status.

#### Back up an encrypted DM attachment

Use this option in a development build to keep a spare copy on another
disk. Run `wbg media list` to find the message ID and attachment index.
With the vault unlocked, replace both placeholders below and choose a new
file in a private directory. You need a complete local copy first, so use
**Keep offline** if necessary. The backup command never contacts a router.

```sh
wbg media backup-file MESSAGE_ID ATTACHMENT_INDEX attachment.wbgmedia --consent
```

To put the file back, unlock the vault that still has the DM and select
the same attachment. You can also use a copy on removable storage.

```sh
wbg media restore-file MESSAGE_ID ATTACHMENT_INDEX attachment.wbgmedia --consent
```

The file contains a version marker and up to 47 MiB of encrypted data.
It reveals length and can be matched to a copy of the same encrypted data.
It contains no media key, filename, account or message history. Wobbegong
checks every part against the live DM and checks available storage before
replacing the local copy. A wrong or damaged file leaves existing data
intact. Neither command can restore a deleted or expired DM, replace a
lost vault or enroll a new device. Deleting the message does not erase
backup files you have saved elsewhere.

#### Reclaim unused local copies

To reclaim unused copies, review the count and ciphertext bytes from
`cleanup-preview`. Then run `wbg media cleanup PREVIEW_ID --consent` with
that output's `preview_id`. If the reviewed copies change, get a fresh
preview before retrying. Cleanup retains copies referenced by messages or
current drafts, along with relay replicas and Space history.

#### Return freed database space to the system

Deleting local copies makes their space reusable inside the encrypted block
store. To shrink the database file after removing copies, stop Wobbegong for
that vault and run this command with your usual vault selection.

```sh
wbg media compact
```

The command reports the database file size before and after compaction and the
bytes reclaimed. It retains saved blocks and relay expiry records. SQLite can
need up to twice the original file size in temporary free space.
[SQLite compaction](https://www.sqlite.org/lang_vacuum.html#how_vacuum_works)

For an installed Linux user service with a saved vault selection, run these
commands on the host.

```sh
if systemctl --user stop wobbegong-headless.service; then
  wbg --service-vault media compact ||
    printf '%s\n' 'Compaction failed. Restarting Wobbegong.'
  systemctl --user start wobbegong-headless.service
fi
```

#### Change the media limit

On the desktop or headless host, use `wbg` with the same vault selection as
the launcher or daemon. Start Wobbegong with that data directory once before
saving a limit. Check the saved value, then save a different cap in MiB.

```sh
wbg media limit
wbg media limit 512 && wbg media limit apply
```

The first change saves the cap for future startups. **Apply** reads the
saved cap through owner IPC and changes it on the running daemon. If the
command reports `media_limit_in_use`, wait for active transfers to finish
and rerun `wbg media limit apply`. The running cap stays in effect until
the change succeeds. While transfers hold reservations, lowering a router's
cap must leave room for saved blocks, pending bytes and the configured local
reserve. With no reservations, a lower cap can leave saved blocks over the
limit. They stay readable, and new writes wait for room.
The owner can also apply a saved cap by restarting without a quota override.
An explicit startup flag such as `--media-quota-mib 256` selects the initial
cap until an owner applies the saved setting.

If the Linux user service has a saved vault selection, use these commands.

```sh
wbg --service-vault media limit 512 && wbg --service-vault media limit apply
```

Run `wbg media limit default && wbg media limit apply` with the same vault
selection to return to the default of 256 MiB. Saving the default also clears
a malformed limit file. Existing encrypted blocks stay readable when you
lower the cap. New uploads and offline saves need space within the new limit.
**Account and Vault** shows the running and saved caps when they differ.
In `wbg status`, look for `quota_bytes` and `configured_quota_bytes`.

#### Inspect relay storage

On a relay, `wbg status` reports `relay_active_copies` and
`relay_active_bytes` in `media_storage`. **Account and Vault** shows the same
totals as tracked live relay copies. They include complete, unexpired copies
with a recorded relay storage role. Pending uploads and expired bytes appear
separately. Undated copies stored before role tracking remain readable and
count toward overall quota. Use these figures for capacity planning. Host
credit is still part of the later storage roadmap.

The same views show free relay upload slots and the ciphertext byte ceiling
for one new copy. In `wbg status`, these are `relay_free_upload_slots` and
`relay_new_copy_limit_bytes`. The ceiling includes staging reservations and
the local disk reserve. It reaches zero when uploads are paused, every
staging slot is busy, or there is no usable quota. Reclaiming expired copies
can free additional space under the existing retention policy.

#### Pause new relay uploads

On development builds after v0.1.4, these commands use the
[separate router profile](ROUTER_LINKS.md#keep-router-storage-separate-from-chat).
Pause takes effect immediately and survives restart.

```sh
wbg router media relay-uploads pause
wbg router media relay-uploads
```

Uploads that already reserved space can finish. The relay keeps serving stored
copies through their existing retention and continues forwarding messages.
`wbg router status` includes `relay_uploads_paused`. The reported free capacity can be
used again after you resume.

Updated senders report paused uploads separately from out-of-space failures.
The CLI reports these refusals under `relays_paused`. Each one uses an
attempt. The sender can keep trying other connected relays within its
configured limit.

```sh
wbg router media relay-uploads resume
```

#### Reserve local space on a relay

To leave space unused within the router's media quota, add
`--relay-local-reserve-mib 64` to the `wbgd --relay` startup command.
For example, with the daemon stopped, this starts a loopback relay with
a 256 MiB encrypted block quota and a 64 MiB reserve.

```sh
wbgd --relay --media-quota-mib 256 --relay-local-reserve-mib 64
```

New incoming copies must leave 64 MiB free after accounting for saved blocks
and pending uploads. Chat attachments use a separate profile. Existing relay
copies remain available under their original retention. Omit the reserve flag
on the next start to allow incoming copies to use all remaining space.
`wbg router status` shows the reserve and the quota
remaining for new relay uploads.

#### Stop uploads to a router

In development builds after v0.1.4, open **Mesh and routers**. Expand
**Media uploads** on a router and choose **Stop media uploads**. You can
still route messages and play existing files through it. Use **Allow media
uploads** to reverse the choice, even if the router is offline.

This setting covers all addresses using that router key. It survives a
restart or a forgotten connection. New keys allow uploads by default.
Choose **Only routers I choose** as well to limit discovery. The setting
applies to this profile on this device. Other people can make their own
copies. A transfer already sent can finish and existing copies can remain.

New attachments, imported media, Space history snapshots, restores, repairs
and temporary sharing skip the excluded key. An explicit transfer to that
key fails. Scheduled jobs may resume when you allow uploads again. When no
router accepts a new snapshot, Wobbegong keeps the previous history pointer.
People who join later may miss messages.

Run `wbg status` to find a router in `relay_connections.restore_targets`.
Replace `HOST:PORT#KEY` with its exact entry to stop uploads.

```sh
wbg peers deny-media 'HOST:PORT#KEY'
```

To allow uploads again, use the original entry shown under
`relay_connections.media_denied_specs`.

```sh
wbg peers allow-media 'HOST:PORT#KEY'
```

#### Limit automatic relay copies

On the desktop or headless host, use `wbg` with the same vault selection as
the launcher. Read the saved setting, then set a limit for the next startup.

```sh
wbg media relay-limit
wbg media relay-limit 2
```

Restart Wobbegong to use the saved limit. For a Linux user service with
an explicitly selected vault, paste the following from a shell that has
`wbg` on its path.

```sh
wbg --service-vault media relay-limit 2 &&
  systemctl --user restart wobbegong-headless.service &&
  wbg --service-vault ui access-code
```

Use the new browser access code and unlock the same vault after restarting.

Start `wobbegong` or `wbgd` with `--media-relay-limit 2` to override the
saved setting for one run. Each new encrypted attachment contacts at most
that many eligible relay keys. A [DM placement](#choose-where-new-dm-files-go)
can narrow and order this list. Otherwise, the primary goes first if eligible.
A refusal or lost connection uses one attempt and can leave fewer copies. Set the limit to
`0` to keep new uploads on this device until you explicitly restore a relay
copy. Run
`wbg media relay-limit default` and restart to remove this device limit.
Per-DM selections and per-router upload blocks still apply.
If the saved setting is unreadable, automatic relay copies are off at startup
unless you supply an override. **Account and Vault** and `wbg status` show
the active limit and flag a saved change or an unreadable setting.

Recipients without a local copy need to reach a relay that has one.
Open **Relay copy** on a DM attachment with a complete local copy. Choose
one eligible relay or all eligible relays, then select **Restore relay
copy**. If the selected relay disconnects or its key changes before the
restore starts, choose a destination again.

On headless hosts, copy the exact entry from
`relay_connections.restore_targets` in `wbg status`. Pass it to the CLI to
restore on that relay. Omit `--relay` to restore to all connected relays
that allow uploads.

```sh
wbg media restore-relay-copy MESSAGE_ID ATTACHMENT_INDEX --relay 'HOST:PORT#KEY' --consent
```

The automatic limit applies to new uploads, provider imports, and freshly
encrypted DM shares. Existing copies keep their retention. Space history
uses a separate placement path that respects the same router exclusions.

#### Verify a full relay copy

In development builds after v0.1.4, use **Relay copy** on a DM attachment.
Choose one connected relay as the source and select **Verify full copy**.
You can leave the destination blank. This reads the whole file over the
network, even when a local copy exists. **Check relay copies** only asks
for availability reports.

On a headless host, find the message ID and attachment index with
`wbg media list`. Copy the exact source from `relay_connections.restore_targets`
in `wbg status`.

```sh
wbg media verify-relay-copy MESSAGE_ID ATTACHMENT_INDEX \
  --from 'SOURCE_HOST:PORT#KEY' --consent
```

The selected router sees the opaque file handle, the requested parts and
their timing. The daemon uses no other source. It authenticates each part,
checks the whole file and discards the data without saving or uploading
a copy. The read stops after 55 seconds. A timeout can mean the connection
was slow. Keep your local copy if you are unsure.

Success reports the encrypted bytes read (`verified_remote_bytes`) and
elapsed milliseconds (`recovery_ms`). This shows the file could be read
at that time. Future retention and operator independence remain unknown.
`storage_service` stays `unverified` and the read earns no credit.

#### Copy between relays

To copy an attachment from a departing relay, open **Relay copy** on the DM
attachment. Choose the source and a different connected destination, then
select **Copy between relays**. Wobbegong verifies the complete encrypted
copy before sending it. The transfer uses memory, works when the local
media quota is full, and can carry up to 64 MiB of ciphertext. The source
copy stays available through its existing retention.

On a headless host, get both relay entries from
`relay_connections.restore_targets` in `wbg status`.

```sh
wbg media handoff-relay-copy MESSAGE_ID ATTACHMENT_INDEX \
  --from 'SOURCE_HOST:PORT#KEY' --to 'DESTINATION_HOST:PORT#KEY' --consent
```

For several files, run `wbg media list --filename 'clip'` and select the
message and attachment index pairs you want to move. Use up to 16 pairs
in one command after reviewing which files and relays you selected.

```sh
wbg media handoff-relay-copies FIRST_MESSAGE_ID 0 SECOND_MESSAGE_ID 2 \
  --from 'SOURCE_HOST:PORT#KEY' --to 'DESTINATION_HOST:PORT#KEY' --consent
```

The batch copies one file at a time. It continues past a missing source copy
and stops if the destination pauses uploads, a relay pin changes, or the
vault locks. The JSON report lists confirmed transfers, failures and any
unattempted files. Exit status is `0` when the destination acknowledges every
copy and `1` for a partial or unsuccessful transfer. The source retains
its copies under its own retention policy.

To choose the source automatically, select **Find a copy on this device or
connected relays** under **Relay copy**, choose one destination, and select
**Repair relay copy**. The daemon uses verified parts from this device first.
If a part is missing or damaged, it asks the other approved, connected
relays for availability. It can combine parts from several incomplete copies.
Choosing a specific source instead limits the transfer to that source.

Relays see an opaque handle and encrypted parts. The client authenticates
each part and checks the whole file's ciphertext digest and any recorded
plaintext digest before the first upload. One transfer holds at most 64 MiB
of encrypted data, plus working space for individual parts. A gap or failed
check leaves the destination untouched.

```sh
wbg media repair-relay-copy MESSAGE_ID ATTACHMENT_INDEX \
  --to 'DESTINATION_HOST:PORT#KEY' --consent --details
```

The command reports confirmation, a pause, or a quota refusal from the
destination. Exit status `0` means the destination acknowledged the complete
copy. This is a one-time repair.

The **Relay copy** panel shows the last manual transfer in this conversation.
On the command line, add `--details` to `restore-relay-copy`,
`handoff-relay-copy` or `repair-relay-copy` for the same information in
`recovery`. Leaving it off keeps the original response.

- `verified_local_bytes` and `verified_remote_bytes` count each authenticated
  encrypted part once, including its tag. Recovery time includes verification.
  Failed reads, duplicate requests and protocol overhead are excluded.
- `replication_ms` measures the subsequent copy attempt. A paused destination
  can leave `acknowledged_copy_bytes` at zero even after a complete recovery.
  Each acknowledged copy counts one encrypted payload, including when a
  relay already held that exact copy.
- `storage_service` stays `unverified`. A relay's reply does not establish
  fresh disk allocation, independent custody or earned storage credit.
  **Check relay copies** still reports availability without fetching bytes.

#### Share a local original temporarily

In development builds after v0.1.4, open a verified DM attachment's
**Relay copy → Schedule repair…** menu. Under **Temporary sharing**, choose
one connected router and **15 minutes** or **1 hour**. Check the consent box
and click **Start temporary sharing**. Changing the router or duration clears
the checkbox. This requires a complete encrypted original on this desktop.
It never downloads missing parts from another device to fulfill the request.

The first attempt verifies and offers the original. Later attempts check the
router first and replace a missing, partial or expired copy. Each file gets
at most three attempts, at least ten minutes apart. Four files can be active
at once, each on one router. Router limits, pauses and retention still apply.
After a complete upload is acknowledged, the app can send the verified DM
contact a short-lived encrypted hint. The recipient still needs access to
the original and a route to a copy. The hint starts no download.

Use **Account and Vault → Manage relay repairs → Stop sharing** to end the
grant early. Locking the vault, closing the daemon, blocking the contact or
deleting the message or local copy also ends it. Unlocking never restarts
the grant. A part already sent may still arrive. Accepted copies stay subject
to the router's retention policy. Cancel any separate repair schedule below
if you also want to stop that work. Android and router processes cannot
start these temporary grants.

#### Maintain a relay copy in the background

In a DM attachment's **Relay copy** menu, choose **Schedule repair…**.
Select one connected destination and choose **Schedule repair**. Open
**Account and Vault → Manage relay repairs** to review all schedules, refresh
their status, or cancel a repair.

In development builds, if two messages point to the same encrypted file,
only one needs a schedule for a given router address and key. Repeating
the request on the same message keeps its existing schedule. A request
from the other message leaves the first schedule in place. To switch,
cancel the first schedule and explicitly schedule the other message.
Deleting the original message stops its schedule. Wobbegong never moves
that permission to another message. A separately encrypted copy or a
different destination can have its own schedule.

In development builds, each schedule shows the last expiry reported for
that destination. A disconnected router can leave an older date on screen.
A copy may disappear sooner or still be available after that date. An
unknown date gives no assurance of continued storage.

**Reported complete · Router winding down** means the router reported
all parts but its operator is preparing to stop. The CLI shows
`reported_complete_draining`. The schedule keeps its normal timing.
By default, save a copy now or use the attachment’s **Relay copy** menu
to schedule a repair on another router you trust.

**Optional standby in development builds.** Open **Manage relay repairs**
and expand **Choose a standby router** on the file. Choose one connected
router, read the permission, check the box and select **Allow handoff**.
Both routers must allow media uploads. Choose a different host, key and
storage group, within any list of routers selected for this DM. Device
upload limits still apply. You can **Remove standby** even while offline.
Changing a standby requires removing the previous choice first.

This permission applies to one schedule. Saving it sends no file. For
an automatic move, a fresh check must find a complete copy on the original router and hear
that it is winding down. Losing a connection or passing an expiry date
doesn't qualify. If the standby needs a copy, Wobbegong reads and verifies
the file from the original router and uploads it to the standby. It then
reads the whole file back from the standby, even if that router already
reported a copy. Allow enough bandwidth for those transfers.

Only a verified read from the standby switches the existing schedule to
that router and clears the permission. The CLI shows `handoff_confirmed`.
The original copy keeps its own expiry. If the transfer fails, the original
schedule stays in place. You can still save the file while it is available.
Blocking the contact revokes the standby. Deleting the message cancels
the schedule. Neither action can withdraw bytes a router already received.

**If the original router goes offline unexpectedly**, you can move the
schedule yourself. Under **Manage relay repairs**, find the previously
approved standby, review the transfer and choose **Move to standby now**.
The standby must still be connected and allowed. If it already has the
file, Wobbegong reads it back for verification. Otherwise, you need a
complete copy on this device for the upload and subsequent read-back.
The move never searches other routers. A stale approval or missing file
leaves the original schedule in place. If you lose the connection during
the move, refresh the schedule to see whether it changed.

Choose **Queue offline save** to try to keep a copy on this device, then
**View queue** to follow progress. This uses your local media allowance.
Opening the list makes no download request. The date alone never starts a
transfer. Saving leaves the scheduled destination and its permissions alone.
In `wbg media relay-repairs`, `expires_at_ms` is a Unix timestamp in
milliseconds or `null` when unknown.

To schedule from a terminal, use the exact relay entry from
`relay_connections.restore_targets` in `wbg status`.

```sh
wbg media schedule-relay-repair MESSAGE_ID ATTACHMENT_INDEX \
  --to 'DESTINATION_HOST:PORT#KEY' --consent
wbg media relay-repairs
```

For a standby, use the ID and current `relay_spec` from that list. Replace
both example addresses with the full entries from your own routers.

```sh
wbg media standby-relay SCHEDULE_ID --from 'CURRENT_HOST:PORT#KEY' \
  --to 'STANDBY_HOST:PORT#KEY' --consent
```

To withdraw permission, repeat the same command with `--remove` added.
For a one-time move to an **existing** standby, use the saved details
from `wbg media relay-repairs`, even if the original router is offline.

```sh
wbg media standby-relay SCHEDULE_ID --from 'CURRENT_HOST:PORT#KEY' \
  --to 'STANDBY_HOST:PORT#KEY' --move-now --consent
```

The vault stores up to 16 schedules and retains them across daemon restarts.
After unlock, the daemon processes due schedules one at a time. It asks
each destination about a given attachment at most once every ten minutes.
It attempts repair when the destination reports a missing, partial or
expired copy. One-time and scheduled repairs use the same source
verification, upload limits and retention rules. `destination_unchecked`
means the request returned no usable report. The normal retry interval applies.
`reported_complete` is the relay's availability report. `confirmed` means
the destination acknowledged the complete upload during a repair.

In development builds after v0.1.4, `destination_unavailable` means the
relay disconnected, its key changed or media uploads are off. The repair
stays due while other schedules run. In **Mesh and routers**, reconnect
the exact approved address and key and allow media uploads. A disconnected
destination cannot trigger an automatic standby handoff.

`transfer_busy` means another transfer held the local slot. In either
case, waiting sends no router request. While the device is awake, the
vault is unlocked and transfers are allowed, Wobbegong checks due jobs
on its next pass, normally every 15 seconds. The ten-minute interval
starts when Wobbegong asks the router about the copy.

A complete copy that would expire just after its next check can move
that check to one second after the reported expiry. This can delay
the check by up to one minute. Missing,
past or distant dates leave the ten-minute interval unchanged. A fresh
check must still report loss before repair begins. Locking, power limits
and unavailable connections can delay the check further. Temporary sharing
keeps its own deadline.

Use the ID printed by the list command to cancel a schedule.

```sh
wbg media cancel-relay-repair SCHEDULE_ID
```

Locking the vault, cancelling the schedule, deleting the message or losing
the approved destination connection prevents further chunks from being
submitted. A chunk already submitted can still finish. Removing only the
device copy keeps the schedule active. Cancelling a schedule leaves copies
already held by routers subject to their own retention policies.

### Search saved media first

In a DM, choose **Find saved GIF** beside a direct Tenor or GIPHY link,
or **Find saved video** in YouTube options. These shortcuts start with
**Available offline only** checked. They search the unlocked vault for
filenames on this computer. Browsing those results sends no search to a
provider or router. Matching names can refer to different files. Open the
preview and check the name and description before sharing.

For a file from another conversation, choose the file and confirm that you
have permission. Wobbegong encrypts a separate copy for the new recipient
and puts it in the draft. This uses storage but keeps the original chat's
file reference and key private. Press **Send** when ready. The shortcut
for an existing copy in the same DM uses that encrypted reference directly.

Typing in the GIF, image or video picker searches saved conversations.
Choosing Wikimedia Commons or Openverse waits for the current saved search.
Wobbegong follows empty local pages until it finds a match or reaches the
end. Changing the query, filter or DM cancels a pending provider choice.
Choose **More** to browse later pages. Each provider page needs a click.

Pasting a supported Commons file link into a DM also checks saved copies
before the provider lookup. If a local lookup fails, **Retry saved search**
keeps the query on this device. The separately labelled **anyway** action
lets you contact the named provider despite the failed lookup.

### Links in messages

The preview target omits recognized tracking fields when the rest of the
query is understood. Choose **Remove tracking from draft** to edit the
first detected link before sending. The original stays in the draft until
you do. In a received message, select the link to **Copy clean link** or
**Copy original**. The stored message stays unchanged.

### Images in direct messages

Choose **Images** in a DM to find PNG, JPEG, and WebP attachments by filename
in saved DMs. **Available offline only** shows images with all parts on this
device. Choose **Preview** to read the copy on this device.
To view a missing copy, enable **Include copies that may be on connected
relays** and choose **Preview from relay**. The preview opens in the picker
for this session. **Keep offline** saves a verified encrypted copy and
reuses any parts still in the session cache. The preview stays open while
you save or load more results. Closing the picker releases its preview.
**Open original message** takes you back to the attachment in its DM.

**Add to draft** reuses the existing reference from the current DM. For a
match from another DM, confirm permission to make a fresh encrypted copy.
The new draft copy counts toward your media quota.

Use **Alt text (optional)** below an image or GIF in the draft to describe it
for screen reader users. The description travels inside the encrypted DM or
Space message and labels the image in the timeline, preview, and still frame.
When you reuse a saved image, you can keep, edit, or clear its description for
the new message. A direct **Share to another DM** includes the original
description.

To find a new image, enter a query and choose **Search Wikimedia Commons**.
Wikimedia receives your query and the host's IP address. Results show
eligible CC0 or public domain PNG and JPEG file pages with their dimensions
and size. Search exchanges metadata. Selecting a result looks for the same
revision in your saved DMs first. For a new copy, Wobbegong verifies and saves
the selected revision as an encrypted attachment. [Wikimedia file search](https://www.mediawiki.org/wiki/Help:CirrusSearch/en#file_properties_search)

**Search Openverse** looks for the same eligible PNG and JPEG formats in a
second catalog. Openverse receives your query and the Wobbegong host's IP
address. Wikimedia receives the matching file IDs and the host's IP address
to verify the current metadata. Choose **More Openverse results** to see
another page. Selecting a verified result uses the same encrypted reuse or
acquisition workflow. Both provider searches are disabled in offline-only
mode. [Openverse image search](https://api.openverse.org/v1/#tag/images/operation/images_search)

### GIFs and Commons media

On the Linux development desktop, paste a direct Tenor or GIPHY `.gif`
link into a DM. **Fetch GIF for draft** contacts that site once, revealing
your IP address. The desktop checks the file and adds it to the encrypted
draft. Review it and press **Send**. The link stays in your text unless
you remove it. Files must be at most 8 MiB, 1,024 pixels per side and
256 frames, with a limit on the total decoded pixels.

Paste the same link again to **Reuse GIF from this DM**. Wobbegong looks
for a matching link and filename in loaded messages from that chat. This
uses the existing encrypted attachment without another upload or site
visit. Check the copy before sharing. A matching name and link cannot
prove who created the file. This shortcut skips provider pages, redirects
and links with query strings.

The composer GIF picker searches three GIFs bundled from Pablo Stanley's
Open Doodles collection (dog, coffee, and sprinting). Browsing the picker
makes no provider request. Selecting a GIF uses ordinary encrypted attachment
staging. Received previews stay session-only unless the reader opts into a
local ciphertext copy. The bundle is one small reference collection per
installation. It does not reserve copies on other nodes or earn contribution
credit. [Original animations](https://www.opendoodles.com/) · [CC0 license](https://www.opendoodles.com/about)

When your device requests reduced motion, the bundled GIF picker shows still
frames. Saved GIF previews and opened GIF attachments also start with a still
frame. Choose **Play animation** to see it move or **Stop animation** to return
to the still frame. The controls use the same opened copy.

In development builds after v0.1.4, turning on reduced motion also stops
GIFs already playing. A full-size GIF closes and focus returns to **Play
animation**. An open picker keeps your search and uses the saved GIF it
already has. You can still play or stop individual previews.

Bob sends Alice a GIF. In their DM, Alice can search the GIF picker by
filename and select the result marked **From this DM** to reuse the original
attachment reference. To share it with Carol, Alice opens Carol's DM, finds
Bob's GIF and chooses **I have permission. Add copy**. Wobbegong verifies
Alice's saved file and encrypts a fresh copy for Carol's DM. Neither action
contacts the original provider. Saved playback uses the encrypted attachment
instead of embedding a provider URL or a public identifier for the viewer.
An adjacent router can still see the client's network address.

Use the arrow keys to move between results. Focus stays on the same result
as more matches load. Choose **More GIFs** to look further back.

Choose **Available offline only** to browse the bundled library and verified
GIF copies saved on this device. The picker hides relay candidates and
Wikimedia Commons search while this filter is on. Adding a GIF follows your
configured relay-copy policy.

**Preview** reads a saved copy on this device. If you only have the message
from another DM, select **Include copies that may be on connected relays**.
This searches references in your unlocked vault. Choose a match and select
**I have permission. Try relay** to fetch a verified copy without contacting
the original provider. Wobbegong reserves local quota before the fetch.
Adding a fresh copy to your draft can also replicate encrypted data to
connected relays. Choose **Send Sealed** when you're ready.

The message can outlive the file. If no verified copy is reachable, the
reference alone cannot play the GIF or supply a fresh copy. Retry when a
relay returns. If the last encrypted copy is gone, ask the sender to share
the original again. A copy already encrypted for another DM has its own
lifetime.

For a Commons link or result already shared in this DM, choose **Find
another copy** to search your other DMs for the exact revision. This search
stays on your device. In the picker, enable **Include copies that may be on
connected relays** to include references without a local file. Confirm
permission before making a fresh copy or trying a relay. If the file is
missing, choose **Find another copy** again. Wobbegong skips that
attachment, looks for the same revision and asks for permission again
before reading another copy. Once you reach the end, a new search can
retry copies that may have come back online.

Searching Wikimedia Commons sends your query and the host's IP address to
Wikimedia. Selecting a result checks the current DM's saved history for that
exact revision, even outside the visible timeline. A match reuses the
reference without another provider request. Otherwise the picker may offer
a saved copy from another DM. If that copy is unavailable, you can retry
it or use **Find another copy** without contacting Wikimedia. Choosing
**Check Wikimedia and add** tells Wikimedia which file you want and
reveals the host's IP address. If no saved copy is offered, selecting the
online result itself authorizes the check and any necessary download.
Wobbegong stops if the selected revision is gone or no longer eligible for
reuse.

Choose **Preview from relay** on a saved result to see the GIF for this
session. Wobbegong verifies the copy and can reuse small copies from its
bounded session cache until the vault locks. An open saved-result preview
stays visible as more matches load or when **Keep offline** finishes.
Changing the search or closing the picker releases that browser preview.
Use **Keep offline** if you want the GIF available after restart.

**Search Openverse** is another GIF discovery option. The query goes to
Openverse, then Wikimedia Commons checks the matching file IDs. Both see the
host's IP address. The picker offers only Wikimedia GIFs whose current
metadata confirms eligibility. Choose **More Openverse results** to try the
next page. Selecting a match uses the same saved-revision lookup and
encrypted attachment flow as a Wikimedia search. [Openverse API](https://api.openverse.org/v1/) ·
[Openverse terms](https://docs.openverse.org/terms_of_service)

To save a GIF without adding it to the draft, choose **Keep offline** in the
picker. The app uses the saved message's attachment and can fetch a verified
copy from connected relays. The GIF then previews locally and can be reused
from the picker. If your vault is at its media quota, open **Vault → Manage
local copies**, free space, and retry. **Keep offline** makes no request to
the original provider.

Where a source permits redistribution, the
[media integration design](../MASTER_BUILD_PROMPT.md#13-youtube-and-media-provider-integration)
adds authorized one-time acquisition and peer reuse. Keep the source and
permission metadata encrypted. A peer cache may expire or disappear, so
show unavailable content honestly and never substitute a provider fetch
without consent. Fund verified durable copies separately from optional caches.

Paste a Wikimedia Commons GIF, PNG, JPEG, or WebM file page link into a DM.
Choose **Check Commons image** for a PNG or JPEG to see its reuse label and
size. Each still image must be marked CC0 or public domain and fit within
8 MiB, 4,096 pixels per side, and 4,194,304 pixels total. Animated PNGs
are excluded. **Attach selected version** confirms the revision and size
with Commons, then reserves space for the complete encrypted copy. If it
cannot fit, Wobbegong offers **Manage local copies** before requesting file
bytes. A failed transfer releases the reservation. Locking the vault cancels
pending Commons checks and downloads and releases their pending reservations.
After reserving space, Wobbegong looks for verified local bytes from an
earlier draft or a saved DM.
If those bytes are missing, Wobbegong can retrieve an encrypted copy from
connected relays using that attachment's existing access. It checks the bytes
against the selected revision and downloads from Commons if no usable copy
responds within the relay deadline. When an attachment
in the active DM already has that file page as its source, **Reuse from this DM**
finds it even if its message is outside the loaded timeline. This stages the
existing reference without uploading a duplicate or contacting Commons. A
recipient still needs an available encrypted copy to play it. **Check current
Commons revision** contacts Commons to look for a newer version.

If the file page matches an attachment from another DM, Wobbegong checks its
saved history on your device. Choose **Add saved copy** when the file is on
your device or **Try relay copy** when the history has a reference and the
bytes may still be on a connected relay. Confirm permission to stage a fresh
encrypted copy in the current draft. Wobbegong checks the bytes against the
saved revision and carries its attribution into the draft.
If a copy is unavailable, retry it or choose **Find another copy** to
check your other DMs. **Check current Commons revision** contacts
Commons separately.

In a DM, choose **Video** to find [streamable videos](#video-transfer-and-playback) by
filename across your DMs, including older messages. **Available offline only**
shows files with a complete set of chunks on this device and hides provider
search. Wobbegong authenticates the bytes when it opens or copies a video.
Enable **Include copies that may be on connected relays** to try another DM's
saved reference when its bytes are missing locally.

Choose **Add to draft** for an uploaded video or select a Commons video's
filename. A match from the current DM reuses its existing attachment reference
without saving another copy. For a clip from another DM, confirm permission
to make a fresh encrypted copy from this device or an opted-in relay. That
copy counts toward your media quota. Send the draft when ready.
**Open original message** still takes you to the uploaded attachment.

Choose **Play saved video** to preview a stored clip in the picker. This
playback reads authenticated parts from disk and stops if a part is missing
or damaged. Choose **Play from relay** on an opted-in relay result to play
through connected relays. Both actions use the saved attachment without
contacting Wikimedia or adding anything to the draft.

While playing a relay copy, choose **Save as you watch** to retain the parts
that arrive during playback. **Keep offline** reuses the cached parts and
fetches any that are missing. The daemon verifies the complete encrypted
copy before saving it within the media quota. If quota blocks a complete
staged copy, free space in **Vault → Manage local copies** and choose
**Retry saving offline**. Retrying a stage uses the parts already collected.
After saving, **Play saved video** opens the copy from disk.

For new results, enter a query and choose **Search Wikimedia Commons**.
That action sends your query and the Wobbegong host's IP address to Wikimedia.
Choose **More Wikimedia results** to send the same query again for the next
page. This can find matches after a page with no eligible results. Earlier
matches stay visible. Results show eligible GIFs and WebM clips with reuse
information. Video results include running time and size. Choosing a result
checks the exact revision in saved DMs.

When there is no saved match, choosing a result verifies the revision and
downloads it into the encrypted vault under the media quota. If a selected
saved copy fails, **Check Wikimedia and add** makes a fresh provider request.
Sent copies use the attachment player and can be kept for offline replay.
[Commons file search](https://www.mediawiki.org/wiki/Help:CirrusSearch/en#filemime)

### Keyboard and touch controls

Tab to an image and press Enter to open it full size. **Close image** or
Escape returns focus to the original image while it is still in the chat.
In the GIF picker, use the arrow keys to move through results. Reduced
motion shows a still frame until you choose **Play animation**.

Long WBG0 codes fit on one line. Tap the shortened code or focus it and
press Enter to copy the full value. Treat an invitation code as private.

### Voice notes

In a DM, choose **Voice** and allow microphone access. **Stop recording**
releases the microphone so you can listen to the clip. Choose **Attach voice
note**, then **Send Sealed** to send it. Recordings stop after 60 seconds and
are limited to 1 MiB. The preview stays in browser memory. Attaching it uses
the encrypted media quota and can place sealed copies on connected relays.
Close the recorder, switch conversations, or lock the vault to discard the
preview before attaching. Recording and playback depend on browser support.

## Security and availability model

The target is endpoint-to-endpoint content protection over replaceable network
paths:

```text
capture -> encode -> endpoint protected frame -> WebRTC/TURN/SFU/edge
                                             -> authorized endpoint -> decode
```

DTLS-SRTP protects a WebRTC hop, but an ordinary SFU can access encoded media.
Wobbegong therefore requires an additional reviewed encoded-frame E2EE layer,
expected to use SFrame or an equivalent standardized construction. Relays may
receive only the protected frame plus the minimum authenticated routing,
deadline, congestion, simulcast/SVC, and fanout metadata approved by the media
protocol.

The design does not hide that endpoints can record, forward, or capture media
through the OS or external hardware. It also does not promise a call when every
compatible path is blocked, participants are offline, or an OS denies capture
or background execution.

## Call and signaling state

Signaling is an authenticated native event family carried over the ordinary
E2EE control/event protocol. A call state machine must bind:

- call, room/community, and membership epoch;
- initiating and participating device credentials;
- role (`speaker`, `listener`, moderator, recorder, transcription endpoint,
  media edge) and authorization proof;
- media session and sender epochs, supported codecs/layers, and transport
  candidates permitted by local route policy;
- per-track mute, subscription, screen-share, and consent state;
- selected direct/TURN/SFU/edge topology and bounded failover generation; and
- leave, removal, rekey, expiry, and terminal call state.

Homeservers may assist with durable signaling but do not become media-key or
membership authority merely by forwarding events. Concurrent joins/leaves and
membership changes must have deterministic ordering under the room's declared
state-authority model. Stale or replayed signaling cannot restore a removed
device or an old media epoch.

## Sender keys and protected frames

Each sender/track/call epoch has distinct media key material and counter space.
The authenticated frame context includes the exact call, membership/sender
epoch, sender device, track, codec configuration, layer, key ID, and frame
counter plus the narrowly allowed clear routing metadata.

A sender persists counter allocation crash-safely. If recovery cannot prove
that the next counter is unused, it allocates a new key and key ID before
protecting new encoded content. A retry or multipath duplicate may resend the
byte-identical saved protected frame with the same key/counter; it may never
protect different content under that pair. Receivers reject duplicate,
out-of-window, cross-sender, cross-track, cross-call, and cross-epoch frames.

SFrame's surrounding sender authentication and membership binding must be
explicitly specified and tested; naming SFrame alone is not a complete group
media protocol.

## Topology

### Direct and operated paths

Small calls may use direct WebRTC when every participant's route/privacy policy
allows peer address exposure and measured uplink is sufficient. Relay-by-
default privacy should remain available. ICE candidate gathering must obey the
selected policy: an anonymity-only mode never gathers or sends clearnet host,
server-reflexive, or direct candidates.

TURN provides connectivity and IP shielding but consumes relay bandwidth.
Larger calls use a reviewed SFU. Neither function is a trusted content
endpoint, and each reservation is bounded by participants, tracks/layers,
bitrate, bytes, duration, connection count, and fanout.

### Cooperative media edges

An explicitly opted-in capable desktop may run an isolated keyless SFrame edge
after current reachability, sustainable upload, churn, and physical reservation
checks. A listener is never silently promoted because it joined or viewed a
stream.

A publisher sends one protected simulcast/SVC set and at most one explicitly
budgeted standby. Ingress and edges enforce the same fanout and egress limits.
Excess listeners may form an authenticated acyclic bounded-depth tree/DAG whose
branches receive only subscribed protected layers. The topology is bound to the
call epoch; parents and children authenticate, loops and duplicates are
rejected, congestion feedback is bounded, and a failed edge triggers a measured
reparent/failover policy.

Publisher upload is proportional to encoded layers, and aggregate delivery is
proportional to listeners times selected layers. An everyone-publishes/
everyone-watches grid can approach quadratic aggregate demand; the product must
admit fewer publishers/layers/listeners or show degradation rather than claim
automatic scale.

## Codec and media baseline

The final codec matrix is a measured ADR decision. Selection must consider:

- royalty/patent and open-implementation constraints;
- browser, Linux, GrapheneOS, Android, iOS, and macOS hardware acceleration;
- low-delay behavior, loss recovery, DTX/FEC, scalability/simulcast, and screen
  content;
- CPU/GPU, memory, battery, thermal, binary-size, and driver stability;
- color, HDR, alpha, resolution, and accessibility requirements; and
- interoperability and safe-decoder maintenance.

At minimum, every supported target needs a required audio baseline and a
required video baseline, plus explicit optional codecs. A peer advertises exact
decode/encode and hardware/software capabilities; negotiation chooses an
intersection inside the authenticated transcript. Unsupported codecs or
profiles fail visibly and never trigger an unprotected transcoding service.

An SFU forwards protected encoded layers and normally does not transcode. A
transcoding/recording endpoint is a conspicuous authorized decrypting
participant with its own keys, retention, output recipients, and call rekey.

## Space call audience

In the development client, open **Voice / Screen** and check the destination
and participant names. **Audio & screen** counts other people in your local
call list. Any current Space member can join without approval, including
someone outside your contacts. Use a separate Space for a smaller group.
Everyone needs an updated app for Space calls.

Each sender waits for a signed response to its current join before
sharing new audio and screen frames with that member. The app uses
separate keys for each recipient and replaces outgoing keys when that
audience changes. A signed leave removes the participant on receipt.
If the leave never arrives, the sender stops sharing with that device
after 90 seconds without a fresh announcement. The app announces
participation every 25 seconds. Keep the devices' clocks synchronized.
Rejoining requires a new response. Recipients can keep earlier recordings.

**Last known** means the mesh is offline, the browser lost live updates or
it could not confirm the list. Reconnect and choose **Sync** to read the local roster
again. A name on that list does not confirm delivery or playback. This
change leaves direct calls and ordinary unmatched local room names unchanged.

### Private owner broadcasts

In a Space channel, choose **Format → Owner broadcast**. This opens a
separate room from the regular group call. Everyone needs an updated
client and daemon. An older daemon may treat a broadcast name as a local
room where nobody else can hear you.

Only the Space owner can present. Choose **Join as presenter** and turn
on the microphone, camera or screen separately. Every current Space
member can choose **Join as listener**, even before the presenter joins.
Listeners can adjust playback volume, mute or leave without giving the
browser permission to use a microphone or camera. Changing their transmit
settings cannot grant permission to present.

The participant list identifies the presenter and listeners. Members can
see who joins. When the presenter leaves, listeners can wait or leave.
Use **Leave**, select **Group call** and join again to hold a discussion.
There is no public stream, guest link or built-in recording. People who
receive a stream can still record it outside Wobbegong.

## Audio behavior

The client must implement input/output device selection and quick switching,
mute, deafen, push-to-talk, voice activity where enabled, per-user volume and
local mute, echo cancellation, noise handling, gain, DTX/FEC, jitter buffering,
and route changes without misstating security state. Voice activation exposes
an obvious threshold meter. Noise suppression and automatic gain control can be
disabled, and music mode is a separately selected capture/processing profile.

Priority-speaker policy and commander/whisper equivalents require explicit room
policy and visible sender/recipient state. They do not create moderation,
membership, or decrypting authority, and they cannot silently override a local
mute, deafen state, or safety control.

Push-to-talk and mute/deafen shortcuts are platform capabilities, not protocol
assumptions. Global input hooks may be unavailable or restricted on Wayland,
sandboxed packages, mobile platforms, or when accessibility permissions are
denied. The feature matrix must show whether a shortcut is app-focused,
portal-mediated, global, conflicted, experimental, or unsupported. Mobile uses
visible platform-appropriate controls instead of claiming global hotkeys.

Audio capture indicators and OS permissions remain visible. Muting must stop
media at the earliest reliable capture/encode boundary and update authenticated
call state; it cannot prevent a compromised OS or device from recording.

In a DM, **Voice call** and **Answer** request microphone access in
standard mode. Choose **Mute** to release the input and **Unmute** to
speak again. If the browser cannot capture audio, the call bar shows
**Mic unavailable**. In a Space, use **Unmute microphone** and **Mute
microphone**. A browser without microphone capture can send a test tone
in a Space. While waiting for microphone permission, the call button reads
**Cancel microphone request**. Canceling, leaving the call, or locking the
vault closes the microphone stream even if permission arrives later. Denying
permission leaves call audio off.

In a browser call, press and hold **Hold to talk** with a mouse or touch, or
focus it and hold **Space**. Wobbegong opens the microphone for each hold.
The highlighted button means the microphone is live. Releasing or moving
focus away stops capture. Closing the call controls, switching tabs, or
losing the event stream also ends the hold. If permission arrives after you
release the button, hold it again to talk.

In a [direct call](../clients/wobbegong-secure/README.md#voice-calls-in-dms),
choose **More** to see the extra controls. Open **Call devices** in a joined
call to choose a microphone or speaker.
The browser may show more choices after you allow microphone access.
Changing the microphone while it is live stops the old capture and opens
the selected device. If it fails, the microphone stays off. Browsers with
audio output switching can apply a speaker during a call. If the browser
reports the selected speaker is unavailable, choose an output to resume
call audio. Device choices last until you leave the call or lock the vault.

Losing the live event connection stops the microphone and cancels pending
permission requests. When the call reconnects, unmute or hold **Hold to
talk** again. Selecting a microphone while muted keeps
capture off. Speaker and participant mute settings stay in effect while
you remain in the same call.

Open **Participant audio** in a joined call and select a participant to set
their playback volume or choose **Mute participant**. The controls affect
only your browser. Other callers keep their current volume. **Deafen**
silences everyone. Participant settings last until you leave the call
or lock the vault.

## Video and screen sharing

In a DM, both people verify each other and join the same voice call.
Choose **More → Start camera** and grant browser permission to
share your camera. Each person can start and stop their camera independently.
Camera capture requests video only. The preview and **Stop camera** control
appear while capture is active. Close the camera, leave the call, hide the
tab, or lock the vault to release it. A lost event stream also releases it.
Open **Call devices** to choose a camera. Your browser may list more options
after you grant camera access. Changing or unplugging the selected camera
stops sharing. Choose **Start camera** to share with an available device.
Leaving the call or locking the vault clears the selection.

Both endpoints need a camera-capable build. The prototype sends up to four
320 × 240 JPEG pictures per second in a separate authenticated camera
context. An authenticated stop clears the contact's preview. If the stop
cannot reach them, their last picture clears after four idle seconds.
These pictures are live call data. Wobbegong does not save them as
attachments. Camera sharing is available in verified DM calls and to the
presenter in a private owner broadcast.

The browser clears the remote screen preview when the event stream drops.
After reconnecting, it reloads conversation state before showing newly
received live frames. Voice and screen frames received during that reload
are discarded.

The sender's browser also stops capture if the event stream or last peer
disconnects. The app discards any pending selection and releases tracks if
the browser grants permission later. Viewers clear their last picture when
the stop arrives or their preview times out. After reconnecting, choose
**Share Screen** to start a new share.

Before selecting a screen, choose **Standard** (640 × 320, up to three
frames per second) or **Economy** (384 × 192, one frame per second).
Both fit the whole picture inside the frame. The persistent stop control
shows the selected surface when available, picture size and audio state.
The call can show a main picture and up to two more presenters. In
development builds, select a picture to follow that presenter live in
an enlarged view. Press Escape to return. Collapsing the call controls
keeps them closed as new frames arrive. The button shows how many screens
are live. **Stop screen sharing** stays available to the presenter.

Screen sharing lets others watch. It grants no control of your device.
The enlarged view has no download button, but viewers can still take
screenshots or record their display. A stop, departure or four seconds of inactivity
clears that presenter's picture and any enlarged view of it. Stopping your
own capture clears your preview immediately, even if the network stalls.

While the picker is open or capture is active, this tab pauses message
chimes and desktop alerts. Unread counts still update. Cancel or stop to
restore your previous alert setting. Silence other apps and tabs yourself
and share a single window when possible.

For tab sound, mute the microphone, select **Include tab audio**, then
choose a browser tab and enable sound in the browser picker. Each new
share starts with sound off. Wobbegong uses the call's mono voice channel
for one source at a time. Microphone and hold-to-talk controls are
unavailable while sending tab sound. Stop the share to switch back.
Window, desktop and unidentified sources remain video-only, as do tabs
without a single live audio track. A lost or muted audio track stops
tab sound. No microphone is opened as a fallback.

Camera and screen sources are separately authorized tracks. Starting or
changing a screen share requires current user action and the platform's native
capture consent. The UI shows the selected monitor/window/region, viewers,
audio-sharing state, resolution/framerate, and a persistent stop control.
Hardware encoding and per-application audio are capability-detected and exposed
only where the OS path supports them. Recording or streaming state has a
persistent accessible indicator; lack of a requested capability is explicit.

Protected frames still reveal bounded routing and quality metadata. Screen
content can expose secrets, notifications, other windows, clipboard state, and
personal information before encryption at the endpoint; provide preview,
window/region selection, notification suppression guidance, and a clear live
indicator.

Thumbnails, snapshots, captions, and recordings are new content objects with
their own encryption, recipients, provenance, retention, and consent. They are
not harmless metadata.

## Recording and transcription

In-app recording or transcription is disabled by default. Enabling it requires
the room/call policy and explicit participant consent defined for the mode.
The decrypting endpoint joins visibly, changes the recipient set, and triggers
the required rekey before it receives frames.

Its output is encrypted only to selected recipients and binds the call/track
range, consent record, owner, destination, transformation/model/service,
language where applicable, retention, and deletion state. Stopping/removing the
endpoint revokes future access and rekeys; it cannot erase already received
plaintext or outputs.

Remote speech/model services are separate third-party recipients and require
new explicit disclosure and consent. Under the workload-safety moratorium,
private-AI execution, whether local or external, and training/fine-tuning are
prohibited. An on-device or self-hosted label does not waive that gate.

## Routing, failover, and privacy

The path manager classifies media by latency and privacy requirements rather
than forcing it through a generic reliable stream. Direct WebRTC, TURN, operated
or cooperative SFUs/edges, and explicitly degraded experimental routes publish
separate capabilities and measurements.

Failover uses a new authenticated path/session wrapper. The same saved protected
media frame may traverse two paths, but independent WebRTC paths keep independent
ICE/DTLS-SRTP state. Reconnection does not change portable identity or call
membership. The UI distinguishes direct, relayed, anonymity-routed, degraded,
reconnecting, audio-only, and unavailable states.

A TURN/SFU/edge can observe adjacent addresses, timing, call duration, bitrate,
packet size, loss, selected layers, participant-scoped routing handles, and
topology. It must not receive room names, stable portable identities, plaintext,
media keys, captions, or content semantics. Padding and traffic shaping can
reduce selected leakage but cannot make interactive media traffic-analysis
resistant.

## Quality, congestion, and resource admission

Every path maintains endpoint-local measurements for latency, jitter, loss,
throughput, congestion, availability, and recent failures. Advertised bandwidth
is only an eligibility hint; it cannot improve positive ranking or earn credit
without independent measured delivery.

Admission reserves worst-case or policy-bounded bitrate, bytes, duration,
connections, packet rate, CPU/GPU, memory, encoder/decoder capacity, and
publisher/relay fanout. Local foreground communication keeps its configured
floor before donated relay traffic. Congestion control may reduce layers,
resolution, framerate, or video participants while preserving control and audio
where possible.

Bandwidth, battery, and low-resource modes publish their exact capture,
encoding, video-layer, and background tradeoffs. They may reduce quality or
disable video but do not weaken E2EE, abandon room membership, hide reconnect/
re-ICE/rekey state, or silently enable a different route privacy class.

The initial measurable target is p95 capture-to-playout below 200 ms, join-to-
audio below two seconds, and warm reconnect within five seconds on a documented
regional broadband test. These are target hypotheses, not current results. The
test report must name hardware, OS, codec, bitrate, FEC/DTX, topology, geography,
load, impairment distribution, instrumentation, and objective/human quality
threshold. A measured ADR may revise a target.

## Platform constraints and order

Promotable client delivery is Linux desktop, GrapheneOS/no-Google, broader
Android, then Apple. Platform-neutral/shared-core media research may continue,
but later-platform native work may run early only through ADR 0004's manual,
one-shot, aggregate-capped, disposable, nonblocking probe exception. It cannot
become recurring CI, retained product work, or support evidence.

- **Linux desktop:** use PipeWire/portal capture where required; test compositor
  differences, device changes, sandbox permissions, hardware codecs, and
  shortcut/overlay limitations.
- **GrapheneOS:** no-Google startup and normal calling; user-visible foreground
  service/CallStyle/Telecom behavior; explicit microphone/camera/screen consent;
  Doze, force-stop, reboot, profile, VPN lockdown, and notification denial on
  supported physical Pixels.
- **Broader Android:** retain the no-Google path while adding optional FCM and a
  declared API/OEM/power-management/device matrix.
- **iOS:** integrate AVAudioSession, CallKit, WebRTC, protected-data lifecycle,
  and opaque APNs/PushKit wake hints without claiming guaranteed background
  delivery.
- **macOS:** integrate native capture/privacy permissions, notifications,
  secure storage, codecs, signing/notarization, and update behavior.

Phones remain opportunistic leaves. They never count as durable storage,
always-on media edges, relays, or validators, and contribution stops when the
portable policy or native OS constraints fail.

## Hosted-media provider adapters

**Development desktop.** Choose **Play here** to watch alone or **Watch Together**
to sync in a DM or Space. Each viewer chooses a source. Opening the panel
doesn't contact YouTube.

- **Open local copy** plays an MP4 or WebM from your device. Choose the
  same cut of the video so that timestamps line up. Wobbegong does not
  upload the file or check that the two copies match.
- **Play video** uses a recent `yt-dlp` on Linux to fetch a temporary copy
  from YouTube. **Download video** saves those same bytes without fetching
  them again. The file player adds no ads. Any ads recorded in the video remain.
- **Attach to DM** puts the fetched file into the current encrypted draft.
  Review it and press **Send**. Your contact can play the attachment without
  contacting YouTube. This uses the ordinary attachment size limit, just
  under 48 MiB. Larger files can still play and download.
- **Play DM copy** appears when this chat has a matching MP4 or WebM in
  the loaded history. Open the original link with **Watch Together** and
  choose that copy. Wobbegong streams the attachment from this device or
  a shared router. The filename suggests a match. Check that the video is
  the one you expected. No provider request is needed for this option.
- **Load YouTube player** uses the official embedded player. It may show ads.
  This option needs no developer key or Wobbegong metadata service.

Fresh Linux desktop setup tries to install a recent distribution package
when package changes are allowed. Wobbegong-only updates leave the helper
alone. For **Play video**, use a current `yt-dlp` with EJS and a supported
JavaScript runtime. A preview can supply its own helper and Node under
`libexec/wobbegong-media/bin`. Otherwise the desktop looks for `yt-dlp`
in `/usr/bin`, `/usr/local/bin` or `~/.local/bin`. Reopen Wobbegong after
installing it. This option requires the normal online
Linux desktop session. It is unavailable in offline, router and managed mesh
setups. The helper requests a public MP4 or WebM with audio, including completed replays,
over HTTPS. Playback waits for the whole file, up to 256 MiB and three minutes.
Only one fetch runs at a time. The helper uses no account cookies or playlists.
If the video is unavailable, choose another source. Playback controls
share timing only. To send the file, choose **Attach to DM** and **Send**.
Both people need access to the bytes, for example through a common router
that accepts media uploads. A delivered text message alone cannot guarantee
that the video is available.

The published Linux v0.1.8
still uses the [earlier setup](https://github.com/bouldinnathan/Wobbegong/blob/v0.1.8/docs/MEDIA.md#hosted-media-provider-adapters).

The official player runs on a separate loopback origin without vault access.
YouTube receives the viewer's network address, player origin and playback
activity. YouTube controls availability, ads and streaming. Wobbegong sends
playback timing to participants and does not save or redistribute the stream.
Use **Unload player** to stop. Closing the panel, hiding the app tab or
locking the vault also unloads it. Choose **Disable YouTube integration on
this device** to hide playback actions. Open the link options to enable
them again. The file player works independently of the isolated player.

The development change removes the audience classification lookup. The
player's playback errors do not supply that classification. The
[YouTube developer policies](https://developers.google.com/youtube/terms/developer-policies)
still specify an [audience status check](https://developers.google.com/youtube/data/guides/made_for_kids_status)
for embedded videos. The development build does not meet that requirement.

The target is one provider-neutral interface with capability records for
YouTube, PeerTube, and other lawful providers. Each record binds the provider
and reviewed policy version, media-identifier syntax, placeholder metadata,
player mechanism, account/credential need, quota behavior, supported control
events, privacy disclosure, lifecycle duties, fallback reasons, disable state,
and last policy-review date. Provider-specific behavior stays in its adapter:
an operator must not apply YouTube assumptions to a PeerTube instance or claim
that an instance's remote player is native Wobbegong E2EE. Loading any hosted
player creates a direct third-party data flow outside the native room's content-
encryption boundary.

### Consent and contact boundary

A plain hosted-media link initially renders a safe local placeholder. Rendering
that placeholder MUST NOT contact YouTube, Google, a PeerTube instance, a
thumbnail host, an analytics endpoint, or another remote provider. Remote
contact begins only after a local user click or a specific, recorded, revocable
opt-in for that provider. Before first contact, the UI discloses the destination
and that the official or instance player can receive network address, device,
origin/client, playback, and usage data under its own terms and privacy policy.

Consent is local to each participant and does not follow from room membership,
another participant loading the media, or a remote watch-party command. The UI
keeps a visible provider/source indicator and a local stop/unload control after
loading. Click-to-load, a reduced-contact hostname such as `youtube-nocookie`,
or an operator proxy MUST NOT be labeled `no tracking`, anonymous, private, or
E2EE; the product describes only the remote contacts it actually reduces.

### YouTube profile

The official player adapter MUST use the IFrame Player API and the then-current
required client identity, referrer, and origin handling. It MUST preserve
YouTube source attribution, permitted title and thumbnail presentation,
standard controls, captions, branding, advertising, age and region
restrictions, and provider errors. It MUST obtain each embedded video's current
`madeForKids` status through an authorized official mechanism and enforce the
corresponding tracking and data behavior. If that status cannot be obtained or
trusted, the client degrades to an ordinary external link instead of inferring
it from the content.

The adapter MUST NOT add hidden autoplay or a background player, separate or
extract audio, download or restream provider media, block advertising, obscure
controls or branding, falsify engagement, alter official player behavior, or
proxy around age, region, account, policy, or playback restrictions. A future
implementation must recheck the current
[YouTube Developer Policies](https://developers.google.com/youtube/terms/developer-policies),
[Required Minimum Functionality](https://developers.google.com/youtube/terms/required-minimum-functionality),
[IFrame Player API](https://developers.google.com/youtube/iframe_api_reference),
and [channel-membership API requirements](https://developers.google.com/youtube/v3/docs/members/list)
before each release rather than treating this specification's snapshot as
continuing authorization.

### Watch parties

When a contact shares a video attachment, choose **Follow shared video** in
that DM to open the player and request the contact's current position. The
player uses an already opened complete copy when available. Use **Find shared
video** to jump to the original attachment or YouTube link in saved history.
Both shortcuts stay in the current conversation and disappear when the contact
stops sharing or playback updates expire.

For synchronized YouTube playback, start from a shared link.

1. Choose **Watch Together** beside the link in a DM or Space channel.
   Each person chooses a [video source](#hosted-media-provider-adapters).
2. The person who posted the link controls playback. Other viewers follow
   after loading their player. Press Play if the browser prompts you.
3. Choose **Sync now** to catch up, **Stop syncing** to watch independently
   or **Unload player** to close it. If the player is unavailable, use
   **Open in browser** or **Copy link**.

In the published v0.1.8, the embedded player requires
[a configured eligibility check](#hosted-media-provider-adapters).
In v0.1.7, open the same link in a DM, load each player and choose
**Share my playback** on one device and **Follow contact** on the other.

In a DM, the follower retries an unanswered request
twice and displays when it has received no update. A relay change or event
stream reconnect can request a fresh position while following.
The sharing player sends a periodic position update to correct drift and
recover missed play or pause changes. After about 24 seconds without an
update, Wobbegong pauses the follower and makes one bounded resync attempt.
An interrupted event connection also pauses following. Each outgoing sync
request has a five-second deadline. Disconnecting cancels a stalled request
so the next connection can immediately ask for the current position.
The player stays open, including an already authorized YouTube player.
Small seeks while paused are applied even when the same change would count
as normal drift during playback.
**Stop syncing** cancels pending sends and retries, returns control to the viewer
and leaves the player open. The player and browser may prompt a follower to
press Play again. Guests who encounter a playback restriction can open the
link on YouTube.

A watch party exchanges only the provider media identifier, play/pause/seek
intent, and bounded synchronization timestamps. It never proxies, downloads,
decrypts, captures, or restreams media. Every participant loads the official
player independently and must give clear local consent before synchronized
playback begins. A host's or peer's play command is not local user activation
and MUST NOT be treated as permission for autoplay where current browser,
platform, or provider policy requires a fresh local gesture. Participants can
leave synchronization or unload the player without leaving the room.

### Channel-membership role sync

Optional YouTube membership-to-role synchronization is limited to an
authenticated creator's own memberships-enabled channel, the exact
`youtube.channel-memberships.creator` scope, and every approval YouTube then
requires. The adapter prefers filtered checks for users who deliberately linked
their account over copying or retaining a full member roster. It displays the
exact channel, membership tier, destination community role, responsible
operator, last refresh, and failure/removal behavior. OAuth tokens live in a
scoped secret vault and never enter room state, logs, packages, or another
adapter. Unlink, scope loss, token expiry/revocation, membership loss or change,
and stale-data expiry remove or suspend the derived role through an attributable
audited transition; they never affect the portable Wobbegong identity.

### Credentials, policy links, lifecycle, and fallback

Each operator supplies and controls its own provider credentials and quota. No
project-owned YouTube API key, OAuth client, media proxy, or hosted broker is a
mandatory dependency. The system-browser OAuth flow, least-privilege scope,
credential destination, quota owner, and revocation path must be explicit; an
embedded credential webview is prohibited.

Keep the official player's controls and disclosures intact. The planned
account-linking flow must explain how to manage provider permissions and
meet the provider's disclosure requirements. Explain which API data is
accessed, how it is used, where it is stored, who receives it, its refresh and
retention period, and how to unlink, revoke the token, and request deletion.
The implementation re-verifies and tests current provider deadlines before
release, including any applicable 30-day API-data refresh and seven-day user-
data deletion requirement; these numbers are review triggers, not a claim that
one rule applies unchanged to every data class or future policy version.

Missing or invalid credentials, exhausted quota, disabled-provider policy,
region or age restriction, unavailable `madeForKids` status, player/API error,
unsupported WebView, or platform policy failure degrades to a normal link with
a specific local reason. It never enables a different provider, restreaming
path, clearnet route, account, or privacy mode silently. Users and operators can
disable an adapter entirely; disabling it removes embedded-player and sync
actions without deleting the native room, portable identity, or ordinary link.

Hosted-media promotion begins only in the active platform stage and requires
policy-conformance fixtures, no-contact-before-consent network tests, accessible
placeholder/player/fallback states, credential and deletion lifecycle tests,
watch-party non-restreaming tests, and the declared physical-platform evidence.
It does not advance GrapheneOS, Android, or Apple support ahead of the Linux
gate. Hosted playback also does not lift the crypto-economic or workload-safety
moratorium, authorize local or external private-AI execution or training/fine-
tuning, or create a route for native private media into a third-party player.

## Abuse and failure controls

Before deployment, media paths must resist:

- unauthorized join/subscription, stale membership, sender spoofing, frame
  replay, counter rollback, key-ID collision, and rekey races;
- TURN/SFU use as an open proxy, reflection/amplification source, scanning
  service, or unbounded fanout tree;
- forged offers, Sybil edges, looped/replayed branches, congestion fraud,
  reservation reuse, and settlement for undelivered bytes;
- malformed signaling, RTP/RTCP/SFrame, codec, image, caption, recording, and
  checkpoint inputs;
- CPU/GPU/memory/socket/packet/bitrate/fanout exhaustion and slow-client queues;
- consent confusion for screen sharing, recording, transcription, bots, and
  published broadcast; and
- crash, stale restore, network change, device removal, suspended background,
  and partial-path failure without nonce reuse or silent privacy downgrade.

Open-membership Stage, recording, transcription, decrypting-bot, and published-
broadcast states use distinct security indicators from restricted calls.

## Release gates

A platform may claim media support only after:

1. reviewed WebRTC/TURN/SFU and encoded-frame E2EE implementations are selected;
2. signaling, sender authentication, membership, frame, and rekey protocols have
   canonical schemas and cross-implementation vectors;
3. captured SFU/TURN/edge traffic remains indecipherable through join, leave,
   removal, retry, failover, recording, and rekey tests;
4. nonce/counter crash recovery and duplicate handling pass adversarial tests;
5. permission, background, device, codec, accessibility, and hardware-accel
   behavior passes on the declared physical platform matrix;
6. latency, quality, load, failure, and cooperative-topology results are
   published with assumptions and confidence intervals; and
7. independent media/protocol/security review findings are remediated.

See [cryptography](CRYPTOGRAPHY.md), [protocol](PROTOCOL.md),
[platform support](PLATFORM_SUPPORT.md), and
[the transport matrix](../TRANSPORT_AND_IMPORT_MATRIX.md).
