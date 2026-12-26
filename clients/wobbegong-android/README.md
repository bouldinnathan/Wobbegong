# Wobbegong Android trial and test builds

This internal build uses the same Rust engine, SQLCipher vault, and local
client as Wobbegong Secure. It requires Android 8.0 or newer and bundles
native code for ARM64 and x86-64. The app keeps the vault in its private
storage and locks when it leaves the foreground. Its WebView and IPC stay on
loopback. Device recovery, public router discovery, external link previews
and production distribution are outside this build.

## Try an existing account on an Android phone

Stock Android and GrapheneOS use the same app. For a disposable ARM64
phone, choose the test APK ending in `-arm64-v8a.apk` or `-universal.apk`.
The `-x86_64.apk` build is for a matching emulator or device.
Use a test account and non-sensitive messages. For live delivery on a
linked phone, the standard test build requires **Phone only** mode and
an ADB reverse connection to a test router. Keep the router and ADB on
a computer that will stay running when the original desktop shuts down.

1. [Install Wobbegong Test](#install-on-a-disposable-test-device) in a fresh
   Android test profile. Keep your original desktop vault on the desktop.
   If the installer reports a signing conflict, keep the existing app and
   its data intact. Use a separate test device or a matching build.
2. Open **Use an existing account on this device** and
   [create a device request](#preview-a-desktop-account-link). Give the
   phone its own passphrase. Confirm the device on the desktop,
   [scan the approval](#scan-a-desktop-approval-or-revocation) and
   compare the account ID on the phone before accepting.
3. [Share selected conversations](#update-shared-history) from the
   desktop. For delivery while the desktop is closed,
   [set up an inbox](#check-a-linked-inbox-with-the-desktop-off) for each
   contact. Wait for both approvals before closing the desktop.
4. Send a test message in each direction. Reopen the desktop and check
   that each message appears once in the intended chat.

## Share text to a DM

In a development build, choose **Share → Wobbegong** in another Android app.
Unlock the vault, open the DM you want and tap **Add to draft**. Review
the recipient and text, edit if needed and tap **Send** yourself. The sender
app cannot choose a contact. If the composer already has a draft or an
attachment, choose another DM or finish your draft first. Close dialogs and
stop screen sharing before trying again.

Tap **Discard** to drop the offer. Wobbegong holds it in memory for up to
two minutes and clears it when the client leaves the foreground. Switching
apps locks Wobbegong and may clear unsent drafts. Android and the source
app may retain the original text.

Only plain text is accepted, up to 4,096 UTF-16 units (some emoji use two).
Windows line breaks become single newlines. Files, HTML, other control
characters and bidirectional overrides are rejected.

## Transfer display settings

In development builds after staged v0.1.4, open **Account and Vault →
Transfer browser settings**. You can [copy selected settings](../wobbegong-secure/README.md#transfer-browser-settings)
between a browser and a phone. The code is readable. Include quiet hours
only if you are comfortable sharing your schedule.

Android saves your theme, accent, layout and quiet hours in private app
storage. Wait for **Saved on this phone** before closing the app. These
choices survive a restart even when the local address changes. A phone
does not inherit another browser’s settings from a reused port. The
transfer leaves accounts, notifications, automatic downloads, storage
limits and router trust alone. Android mailbox alerts are separate from
quiet hours in the app.

## Preview a desktop account link

The development WebView shares the [device link form](../wobbegong-secure/README.md#link-a-second-device-in-the-app-preview)
with the desktop. Use a fresh test profile. Keep an existing phone vault
intact. Switching apps can clear the form, so have the codes ready
before opening it. Linking alone gives the phone no chat, history or
recovery access. After confirming the link, choose what to bring over.

In the latest source, open **Use an existing account on this device**
above the account forms. On earlier builds, choose **Link this device
to an account** below them. To enroll the phone, enter its separate
passphrase twice and choose **Create device request**. On later visits,
enter it once and choose **Reopen saved link**. In development builds,
the private inbox app opens the blank device passphrase form when it
finds a saved link on startup. Unlock to check whether the link is
pending, confirmed or revoked. Earlier builds can show “No vault found”
because the original vault stays on your desktop.

- To start with names and IDs, [copy contacts without texts](../wobbegong-secure/README.md#copy-contacts-without-texts).
  Select up to 16 verified contacts on the desktop. On the phone, import
  the encrypted update and choose **Saved contact** to set up an inbox.
  Existing texts and permissions stay unchanged.
- To include recent messages, [request the device list and selected conversations](../wobbegong-secure/README.md#copy-selected-text-history).
  Choose **Read saved copy** to browse saved chats.
- To keep chats current, [set up shared history](#update-shared-history)
  for the phone. After importing two or more shared chats, choose
  **Set up 2 inboxes** (the number varies) to review which contacts can
  [send texts while the desktop is off](#check-a-linked-inbox-with-the-desktop-off).
  Each contact approves delivery separately.

To use a phone and another linked computer while the original desktop
is off, enroll each separately. Keep the original vault on the desktop.
For each chat, [enable linked reply sharing](../wobbegong-secure/README.md#share-linked-replies-while-the-original-is-off)
on both devices with the same router and current device list. For each
request, choose the same duration marked **+ share linked replies** on
the linked device, original desktop and contact’s desktop within 15
minutes. Check each inbox before taking the original offline. The
contact’s desktop needs to be online and unlocked to forward copies.
Approvals expire and need renewal.

In **Phone only** mode, enter the phone passphrase once and choose how
to reopen the link. All choices work offline.

| What you want to see | Choose |
|---|---|
| Contacts without any message text | **Reopen saved link or renew expired request** |
| The oldest new text or unseen reply from another device | **Read saved activity** |
| The latest saved page in the last chat you opened here | **Reopen last chat** |
| The oldest unread text from a contact | **Reopen and read new texts** |
| The oldest unseen reply you sent on another linked device | **Reopen and read linked replies** |

**Read saved activity** works with or without an alert. Expand **Choose
which kind of update to read** for the last two shortcuts. These three
choices open a page only if one chat matches. If several do, choose a
chat and check the full contact ID. In development builds, if that chat
has both new texts and unseen replies, enter the device passphrase
and tap **Read oldest activity** to open whichever came first.
Opening a page clears its reminders on this phone, including any
incoming texts on the same page. It sends no read receipt.

In development builds, **Continue in this chat** below a saved page
shows how many new texts and unseen linked replies remain. Tap it to
return to the passphrase field. **Select next unread chat** clears the
page and selects the next contact with either kind of update. Check
the full ID, enter the phone passphrase and tap **Read new texts** or
**Read linked replies**. If setup is still pending, you can [retry the request
or renew missed setup](../wobbegong-secure/README.md#find-a-saved-conversation)
from the same saved page. Check **Delivery unknown** before sending
the same text again. A missing receipt can mean the text arrived.

In development builds, **Older saved texts** and **Newer saved texts**
also work on conversations built up through the linked inbox alone.
Each page holds up to 50 local texts. Enter the linked passphrase to
change pages. The original desktop can stay off. With an approved inbox,
**Reply from this device** keeps that page visible while you type.
Check the inbox first if you need newer messages. Switching contacts
clears the page and draft.

In development builds, tap **Browse saved pages** after checking a
single inbox with more than 50 saved texts. The latest page stays
visible. Enter the device passphrase and tap **Older saved texts** to
go back one page without another network check.

Refreshing one contact preserves the other copies. For longer gaps,
[catch up on one full conversation](../wobbegong-secure/README.md#catch-up-on-a-full-conversation).
For manual transfers the original account approves each page. Use
**Continue catch-up** to resume after closing the app.

### Resume sharing after adding or removing another device

If the original desktop flags an earlier device list or this phone
pauses replies after an update, keep the phone’s existing vault.

1. On the phone, reopen the saved link and open **Update devices or read
   a conversation**. Enter the phone passphrase and choose **Request
   an update**. Give the request privately to the original desktop.
2. On the desktop, choose **Manage device…** beside the phone. Compare
   the full device ID and select **Prepare device list update**. Leave
   **Device list only** selected, paste the request, enter the desktop
   passphrase and choose **Create encrypted copy**.
3. On the phone, [scan or paste the update](#scan-an-encrypted-update),
   enter the phone passphrase and choose **Import update**.
   **Review affected inboxes** brings paused chats to the
   top. You can still use **Receive only**. The update leaves your
   saved texts on the phone.
4. [Renew each affected inbox](../wobbegong-secure/README.md#resume-replies-after-a-device-list-change).
   If a renewal is already pending, check with the contact before
   discarding it. To keep sharing replies, choose **+ share linked
   replies** and verify the same router on each participating device.

Repeat on the remaining linked devices. If a device was lost, also
[send the revocation notice](../wobbegong-secure/README.md#revoke-a-device-link)
to contacts. A list update alone does not tell them to stop delivery.

Restoring a phone vault from before revocation can bring back old
messages and make the link look active again. A saved confirmation
only describes that local copy. If you still have the phone, sync a
previously shared chat with the original desktop online or record its
signed revocation notice. Keep the notice available until every affected
contact has stopped delivery. Revocation cannot erase an old backup.

### Scan a desktop approval or revocation

1. Create a device request on a fresh test phone. Transfer the request
   privately to the desktop and compare the full device ID before approving.
2. On the phone, tap **Scan approval QR code**. Camera access is optional.
   If the permission prompt locks the app, reopen the saved request with
   the phone’s separate passphrase and tap Scan again.
3. Center the desktop’s approval QR in the rear camera preview. Check
   the device ID. The account ID field stays blank.
4. On the original desktop you unlocked, expand **Show account ID**.
   On builds with **Scan account ID separately**, tap that button on
   the phone and scan this second QR. Compare the entire ID on the phone
   with the desktop and tick the box only if they match. Never scan
   a forwarded image for this check. **Clear scanned ID** lets you scan
   again or enter the full ID directly from the original desktop.
5. Enter the phone passphrase and tap **Confirm account link**.
   On builds with **Confirm and request a one-time copy**, you can
   choose that option to prepare an update request at the same time.
   Give the request to your original desktop within 15 minutes.
   [Choose which contacts or recent texts to copy](../wobbegong-secure/README.md#link-a-second-device-in-the-app-preview)
   there, then [scan the encrypted update](#scan-an-encrypted-update).
   Enter your phone passphrase again to import it. This grants no
   ongoing history or inbox access.
   To sync earlier and future texts instead, open **Request ongoing
   history sync** before confirming. Choose one chat or two to four
   chats. On the original desktop, compare the full device ID, choose
   **Review sync for this device** and [approve the chats to share](../wobbegong-secure/README.md#set-up-shared-history-in-the-app).
   If the phone restarts, reopen the saved link and use **Reopen pending
   request** within the original 15 minutes. Receiving and replying
   while the desktop is off requires separate inbox approval.
6. To record a withdrawal on a phone you still have, reopen the link,
   tap **Scan revocation QR code** and scan the signed notice shown by
   the original account. Enter the phone passphrase and confirm.

Scanning fills one field. The vault checks the signed code on submission.
The app processes frames locally and stops after a scan, cancellation,
45 seconds or leaving the app. You can always paste the code instead.

### Scan the shared router

1. Share history and import the encrypted copy on the phone. On the
   original desktop, expand **Show router QR code** below the copy.
   This stops automatic paging and hides the copy’s QR codes. The
   router invitation contains the address and public key. Keep it private.
2. On the phone in **Phone only** mode,
   choose **Sync this conversation** or **Set up this inbox** for a
   shared chat. With the router field empty, tap **Scan router QR code**.
3. Compare the full address and key with the original desktop. Check
   the selected conversations and duration, enter the phone passphrase
   and confirm. Scanning alone never connects, saves a router or grants
   inbox access.

For an existing inbox in **Phone only** mode, you can also scan its
router invitation during **Check inbox** or **Receive only**. Select up
to four inboxes on that router first. To send a reply in a ready chat,
scan before typing your draft. Compare the address and public key with
the approved inbox router, which may differ from the history router.
Changing the selection while the camera is open cancels the scan.

The app still enforces the pinned route and local network policy. A
desktop address beginning with `127.0.0.1` works on the phone only with
a local router or a test tunnel. The scanner also accepts a matching
numeric private IPv4 invitation from `wbg router invite --qr`.

### Scan an encrypted update

On matching development builds, a linked phone can scan a device list,
contact names or a conversation update up to 16 KiB after encryption.
This also works for the first copy when setting up shared history.

1. On the phone, request the update and give the request privately to
   your desktop. Leave that request active. A new one replaces it.
   If Android locks the app, reopen the saved link. To see the same
   request again, open **Update devices or read a conversation**, enter
   your phone passphrase and choose **Reopen pending request** on
   supporting builds. If the desktop already has the encrypted copy,
   skip to step 3. The original 15-minute deadline still applies.
2. After checking the device ID and creating the encrypted copy, open
   **Show QR code**, **Show 4 QR codes** or **Show 16 QR codes** on the
   desktop. Keep the screen private. For larger copies, transfer the
   whole code privately and paste it instead.
3. On the phone, open **Update devices or read a conversation** and tap
   **Scan encrypted copy**. Center the entire square. For multiple
   codes, keep the camera open and choose **Play parts automatically**
   on the desktop. It cycles for up to 40 seconds. Repeated parts are
   fine. To show a missing part, use **Next part** or **Previous part**.
   Either button pauses playback. Canceling, leaving the app or reaching
   45 seconds clears the parts. Start again with the same copy if the
   request is still valid.
4. Check that the phone filled **Encrypted copy from the original
   device**, enter the phone passphrase and tap **Import update** within
   15 minutes of the request. Scanning alone imports nothing.

### Update shared history

After you [rename a contact on the original desktop](../wobbegong-secure/README.md#rename-a-contact-on-your-devices),
sync that shared chat to refresh its name in the inbox and saved
conversations. No new message is needed. Check the full account ID
when a familiar name changes. For contacts without shared history,
request another contacts-only copy.
If you sync a shared chat while waiting for a contacts-only copy, the
phone keeps the synced name if the copy disagrees. Check the account ID
and sync again to see the current name on the original desktop.

In Phone only mode, the original Linux desktop can also
[share continuing history updates](../wobbegong-secure/README.md#set-up-shared-history-in-the-app)
for selected verified chats. On a fresh link, tap **Set up shared
history** if available. Otherwise open **Update devices or read a
conversation → Catch up on a full conversation**. Enter the phone
passphrase. For one chat, choose **Request full text history**.
For two to four new chats, choose
**Request several shared chats** and let the desktop select the contacts.
Import the encrypted copy. For a single chat, choose **Sync this
conversation**. To refresh several, choose **Linked inbox · Preview →
Sync shared history**, select a saved contact marked **shared history**
and choose up to three others under **Sync other shared chats**. Verify
the contacts and pinned loopback router, then confirm with the linked
passphrase. Use the ADB mapping below. This works without approving
an inbox. The default check lasts up to seven seconds and resumes from
the saved page. To fetch a larger history, select **Keep syncing for up
to 30 seconds this time** before entering your passphrase. Keep the app
open. Normally a chat stops if it waits seven seconds for a page.
If your original desktop is still unlocking or a reply from another
device is on its way, also select **Wait for changes**. Each selected
chat checks again after an unchanged page or a timeout, within the
same 30 seconds. A new text, edit or deletion ends the wait once the
chat catches up. Both options clear after this sync.

During **Check inbox** or **Receive only**, select **Also catch up on
the selected chats** to refresh from the original. History defaults to
seven seconds. For a longer check, select **Keep syncing for up to 30
seconds this time**. To keep queued replies on the phone while the desktop
unlocks, choose **Receive only** and **Wait for changes**. The wait for
incoming inbox texts is separate. Background checks disable history sync.
The Linux-hosted phone interface passed a multi-page router test.
The installed GrapheneOS emulator app retrieved desktop changes both
on demand and during an inbox check. It also opened two shared chats
from one transfer and synced both after restart. If the desktop is off, **No history
update** can appear alongside newly delivered inbox texts.

Use **Review history sync** or the group review button after a
partial update. Check the selected chats and router,
enter the passphrase and confirm. This continues history without
retrying pending replies. After reopening, look under **Unfinished
history transfers** for partial chats that share a saved history router.

On builds from `fa57ac733263`, **Read or continue** also prepares a private
transfer for an unfinished chat. Check its full ID, enter the linked
passphrase and choose **Continue catch-up** to request the next page
without opening the messages. On older builds choose **Read saved copy**
first, then enter the passphrase again to continue.

Choose **Save this router** during **Sync shared
history** to [remember the history router](../wobbegong-secure/README.md#remember-a-shared-history-router).
Reopen the link and review the group under **Shared history**. Confirm
the selected chats and router to catch up without retrying inbox replies.
On the GrapheneOS 17 emulator, debug APK `dc46682e9681` recovered both
chats after a forced restart. Fresh confirmation synced both chats.
Forgetting the first history router left the second one available.

If the desktop [revokes this phone](../wobbegong-secure/README.md#revoke-a-device-link)
while history is shared, a successful sync of that chat can deliver the
signed notice. The phone locks the whole link and closes its chats. To
clear locked copies, reopen the link and scan or paste the notice from
the desktop. A phone that stays offline or never syncs may keep showing
its saved chats. Stopping a single share leaves the link in place.

### Check a linked inbox with the desktop off

This development preview is for a **disposable linked phone in Phone only
mode**. It checks up to four approved conversations through the same
pinned loopback test router. Each inbox check opens a tunnel for up to
seven seconds. The [installed app test](#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
verified sending first, replies and desktop catch-up on the GrapheneOS
emulator. It also resumed pending renewals after the phone app closed
and used both longer durations immediately. A full day of use and
physical phone testing remain open.

Use separate test profiles for Alice’s original desktop, Alice’s linked
phone and Bob’s regular Linux client. Alice and Bob need an existing
verified DM without a deletion timer. Allow any earlier chat grant to
expire. Keep the router and Bob’s client running independently of Alice’s
desktop for the offline test.

1. On the Linux test host, start the [test router](../wobbegong-secure/README.md#test-linked-texts-through-one-router)
   and check its complete `127.0.0.1:port#key` specification. With an
   authorized ADB connection to the disposable phone, map that TCP port
   back to the test host. For example, if the router listens on 19410,
   run `adb reverse --no-rebind tcp:19410 tcp:19410`. Keep ADB connected.
   Use an unused port. Standard builds reject LAN addresses and hostnames.
2. On Alice’s phone, reopen the confirmed link. If Bob’s conversation is
   saved, choose **Read saved copy** and then **Set up this inbox** below
   the texts. This [selects Bob’s account and the request type](../wobbegong-secure/README.md#use-the-inbox-from-a-saved-conversation).
   You can also open **Linked inbox · Preview** directly.
   If Bob’s conversation already has shared history enabled,
   choose **Send new inbox request**. Otherwise choose **Request a linked
   inbox** to create a private code.
   On builds with **Set up 2 inboxes**, tap that button below a newly
   imported shared chat to prepare requests for the same group. After
   reopening the link, **Find a saved conversation** can also group
   chats from earlier transfers on the same route. The button shows
   the number selected, up to four. Uncheck any extra contacts before
   confirming. **Set up this inbox** selects only the current chat.
   If every selected chat has the same saved history address and key,
   the phone fills in the router for review. Compare the full key.
   Saving an inbox address still requires a separate choice after approval.
   To choose the group manually, use **Request other inboxes too** for up to three more
   shared chats that need a new inbox on the same router. Check each
   account ID. All selected requests use the same duration. Follow
   step 3 separately for each contact. To retry one request, choose
   **Review retry or private code** beside that contact and confirm again.
   **Review inboxes after approval** prepares a check of the same group.
   Confirm the selected chats and router before checking.
   Check or enter Bob’s full account ID and enter the router specification. Choose
   **15 minutes** (default), **24 hours** or **24 hours + 15 minutes**.
   To see replies from another linked device while the original is off,
   choose the version marked **+ share linked replies** on each
   participating inbox. [Update both device lists first](../wobbegong-secure/README.md#share-linked-replies-while-the-original-is-off).
   Use matching builds on all devices. Copies stop at the earlier deadline.
   Confirm the account, device ID and router key independently, then use
   the phone’s separate passphrase. Access starts at request time. The
   longest option leaves a full day after the setup deadline. A missed
   revocation may leave access active that long.
3. Keep both desktops unlocked. Choose the same duration, sharing option and router on
   all three profiles and finish within 15 minutes.

   - **Shared route** — On Alice’s desktop, choose [Review requests by device](../wobbegong-secure/README.md#review-a-request-on-either-desktop).
     Under **Choose an approved device**, compare the full ID with
     Alice’s phone, then select **Use this device**. Enter the pinned
     router and confirm with Alice’s desktop passphrase. Select Bob’s
     request, check the contact and device IDs and confirm **Approve and
     send new inbox**. On Bob’s desktop, review requests for Alice, check the
     same ID and confirm **Accept received inbox**.
     Alice can choose **Review remaining requests** to handle the other
     chats separately.
     **Delivery unconfirmed** means the next person still needs to check
     for the request. Retry if it is missing or use the fallback code.
   - **Private codes** — Give the encrypted request privately to Alice’s
     desktop. Follow the [Linux app instructions](../wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app)
     for **Approve my linked inbox** and **Accept a contact’s inbox**.

   For the terminal option, save the complete code in a private file and run
   `wbg device from-code request-folder --consent <request.txt`.
   Follow [steps 2 and 3 in a Linux terminal](../wobbegong-secure/README.md#set-up-the-linked-inbox-in-a-linux-terminal)
   to approve it on Alice’s desktop and accept it on Bob’s computer.
   Alice’s original client can now stay closed.
4. Leave Bob’s desktop unlocked and connected. Within one minute of his
   acceptance, tap **Review inbox after approval** on the request result
   or select **Check inbox** manually. Verify the contact and router,
   enter the phone’s passphrase and confirm the check. Once the
   phone reports you can reply, choose **Reply in this chat** to keep
   recent texts visible or **Write a message** to start an empty chat.
   Confirm **Send from this device** with the linked passphrase.
   If your build offers **Wait for new texts after delivery**, select
   it before entering the passphrase and tap **Send and wait**. Keep
   the app open for up to 30 seconds total. The extra wait starts
   only after your phone verifies the receipt and covers this chat
   alone. You can leave the original desktop off.
   In the pinned lab build, to close the app after sending, select
   **After confirmed delivery, ask to check this chat while the app is
   closed**. This clears the foreground wait. Enter your passphrase and
   confirm **Send from this device**. After **Reply delivered**, review
   the Android prompt and tap **Close and check** for this inbox alone.
   If delivery is unconfirmed, the app keeps the reply for retry and
   leaves background checks off. Use **Receive only** to request checks
   without resending the reply.
   On builds with **Queue for next check**, select it and confirm
   **Queue reply** to save the first text without connecting. Keep the
   phone in **Phone only** mode. On builds from `752310bdddf5`, the first queued
   text remains editable until a check connects. Confirm an inbox check
   before access ends to send it. Unsent texts expire without a delivery
   warning. Send or remove them before switching to an older build.
   If the first minute passes and the phone still shows **Waiting for
   setup**, ask Bob to [retry inbox setup](../wobbegong-secure/README.md#retry-missed-inbox-setup)
   from **Review received requests → Review retry**. Check the phone
   again before the displayed retry deadline. You have up to one minute.
   The original access deadline stays the same. If Bob already sent a
   text, check for that text instead. On older builds Bob can send
   a plain text from the regular chat to finish setup. Use the same
   contact and router. A text can contain up to 2,048 UTF-8 bytes. Keep the app open
   until the result appears. **Reply delivered** means Bob’s client saved it.
   In development builds, a send finishes as soon as the linked vault
   verifies Bob’s receipt. **Check inbox** keeps listening for other texts
   after a retry succeeds.
5. **Saved on this device** means the phone queued your reply locally.
   **Check inbox to send pending replies** prepares a general check
   for this chat. When you confirm, it sends whatever is pending.
   To check the wording first, use **View queued replies**. On newer
   development builds this appears beside the result and keeps the
   same contact and router. You can also find it under **Pending
   replies**. Confirm before the access deadline.
   In builds with **Queue another reply**, check one inbox at a time to
   add another text with fresh consent. Up to eight replies can wait per
   contact. Each check sends them in order as receipts arrive.
   If you closed the app, reopen
   the link in **Phone only**
   mode. Look for **Reply pending** on **Linked inbox**. Under **Pending
   replies**, check the contact ID, unsent draft count and deadline. On builds
   with **View queued replies**, you can confirm the pinned router and
   passphrase to read the queue without connecting. **Review removal**
   lets you remove a reply marked **Unsent**. Builds from `fa57ac733263` also offer
   **Edit reply**. Review the original, correct the text and confirm
   **Save edited reply** with your device passphrase. This preserves
   its place without sending it. A reply marked **Awaiting receipt** may
   already have been delivered and stays locked until confirmed or expired.
   Builds from `3646a34fb0d1` clear the queue view, removal preview and
   unsaved edits when access ends.
   On builds with **Receive only**, tap it to collect new texts while
   keeping unsent replies editable. Confirm the router and passphrase.
   The phone acknowledges incoming texts and can confirm earlier sends.
   It holds all queued replies, including retries, for every selected
   contact. The access deadline still applies.
   Tap **Select to send** if all replies are drafts or **Select for
   retry** if the first reply is awaiting a receipt.
   Enter the same router and device passphrase and
   confirm. This retries the same reply and shows the most recent
   50 saved texts for this conversation. Bob’s normal receipt still
   depends on Alice’s desktop. Reopen both regular clients on the same
   router to return the signed reply and check for duplicates.
   If the deadline has passed, reopen the link. Under **Delivery unknown**,
   the development build shows the number of unconfirmed replies for each
   contact and their latest deadline, even after a later send succeeds.
   Older builds show only the last reply. Tap
   **Review shared history** if available, then confirm the sync with
   Alice’s desktop online. Ask Bob before sending the text again if
   delivery is still unclear.
6. Remove the test mapping when finished. For the example above, run
   `adb reverse --remove tcp:19410` on the same host and device.

On builds with [Find a saved conversation](../wobbegong-secure/README.md#find-a-saved-conversation),
reopen the link and look up the contact by name or ID. Choose **Set up
this inbox** to request access or **Write a message** to start a blank
draft for a ready inbox. Check the access deadline before taking the
desktop offline. **Renew this inbox**
prepares the request for that contact. Both desktops must approve.
If no router is saved, enter the verified address and key again.

In development builds, **Write a message** and **Reply from this device**
can offer **Use matching history router** when you saved only the history
address and the vault verifies the same key for this active inbox.
Check the contact ID and router before tapping it. Choose whether to
send now or queue the draft and confirm with the phone passphrase.
Changing contacts clears the draft. Review pending replies separately.

To review a draft after restart, select its contact and choose **View
queued replies**. If only the history address is saved, check the ID
and key and tap **Use matching history router**. Enter the phone
passphrase and confirm to read the queue offline. **Edit reply** changes
an unsent draft locally. When you reconnect, choose **Review send**
or **Review retry**. Check the contact, router and replies in order.
Enter the phone passphrase again and confirm **Send reviewed replies**
or **Retry reviewed replies**. If the queue changed, open it again.
**Keep queued** clears the preview and leaves the replies on the phone.
You can reopen the queue or add a follow-up without signing in again.

If the connection drops, the router may still deliver a reply when
your contact comes back online. Leave it in the queue and tap
**Recheck 1 inbox · Receive only** to check for a late receipt without
sending drafts. If the phone confirms the reply, it drops out of the
queue. Tap **View queued replies** to review what remains.

You can [save the router on this phone](../wobbegong-secure/README.md#remember-a-router-for-selected-inboxes)
during **Check inbox**, **Receive only** or a new reply. For a reply,
select **Save this router** before confirming the send. A queued reply
or missing receipt leaves the saved address unchanged.
Look under **Saved inboxes**. Tap the review button for a group to fill
in up to four contacts and their common router. Check the full IDs and router key
before entering the passphrase and confirming. **Check inbox** retries
pending replies. If you see **Reply pending**, choose **Receive only**
to hold replies for the whole group. To wait for one contact, open
the saved conversation or search for that contact. **Wait for texts**
selects only that chat and its saved router. Review both before you
confirm. Keep the app open for up to 30 seconds. If the shortcut says
**Receive only**, choose it and check the router before selecting the
longer wait. Changing the router clears the wait option.
You can also select contacts manually and tap **Use
saved router** when their addresses and keys match. A saved address
still requires the test mapping. **Forget saved router** clears one contact’s entry.

If you saved only the history router, look under **Shared history** in
**Phone only** mode. Tap **Receive only** for active inboxes
with the same router key. Check the selected IDs and router, tap **Use
matching history router**, then enter the phone passphrase and confirm.
The original app can stay closed. The phone shows a summary and leaves
drafts queued. To renew instead, bring the original desktop online and
choose **Renew 2 inboxes** in the same section. The count excludes chats
with pending replies or renewals.

When the original desktop is back online, you can also use a saved
inbox address to [catch up on shared history](../wobbegong-secure/README.md#remember-a-shared-history-router).
Under **Saved inboxes**, tap **Review history sync** or **Review sync
for 2 chats**. Check the IDs and key, tap **Use matching inbox router**,
then enter the passphrase and confirm. These shortcuts appear as soon
as the vault verifies the match. With older builds, reopen the link.

Use **Saved contact** to
[check up to four linked inboxes together](../wobbegong-secure/README.md#check-several-linked-inboxes-together).
Use the same router and ADB mapping for each one. In builds from `3646a34fb0d1`,
select **Read new texts if only one selected chat has them** before
confirming to open that chat’s first unread page below the summary.
The option resets after each check. You can also select it during a
group history sync. The GrapheneOS 17 emulator check used **Receive only**.

To read one chat when several have updates, choose **Read oldest
activity in** under **After this check**. Compare the full contact ID
and confirm with the device passphrase. Only that chat’s first unread
page opens. **Reply in this chat** keeps it above a blank draft.
Other chats stay unread, including after restarting the app.

Keep the app open until the summary appears. Tap **Write a message**
on one ready inbox to start a new draft for that contact alone. Review
the contact and router before confirming. To see the texts first, tap
**Read saved copy**.

In development builds, **Recheck 2 inboxes · Receive only** selects
only failed checks and inboxes still waiting for setup. The number
varies. Review the contacts and router and confirm again. This leaves
queued replies on your phone.

If Bob [stops delivery to this phone](../wobbegong-secure/README.md#stop-one-linked-inbox)
and gives Alice a private notice, select Bob in **Linked inbox · Preview**
and choose **Apply stop notice**. Paste the encrypted code and confirm
with the phone’s passphrase. This works offline. Resolve pending renewals
and review unsent drafts first. Once verified, the inbox closes.
Alice can still read saved texts and reply in her other active chats.

On builds with **Renew inbox**, follow the
[renewal steps](../wobbegong-secure/README.md#renew-a-linked-inbox) using
the phone as the linked device. Keep the ADB mapping in place until testing
ends. After reopening the link, look under **Saved inboxes**. Tap
**Renew 2 inboxes** to review ready chats with matching inbox and history
router keys. The number varies. To pick chats yourself, use **Send
renewal request → Renew other inboxes too**. Select up to four ready
chats sharing the same router and duration. Handle any
pending replies separately. The original desktop must approve each chat,
and each contact must accept. Tap **Review pending confirmations** to
prepare a check of the same group. Review each ID before confirming.
After a restart, reopen the link in **Phone only** mode. In development
builds, **Saved inboxes → Review 2 confirmations** prepares up to four
pending renewals with the same saved inbox address and router key.
This shortcut lasts only while those saved addresses remain valid.
To select chats individually, look under
**Linked inbox · Preview → Pending inbox renewals**, check the full contact
ID. If the contact chose **Accept received renewal** or
**Accept and send confirmation**, choose
**Check for confirmation** within one minute. Under **Check other
confirmations too**, select any other pending chats using the same
router. Verify the pinned router. To finish setup in the same check,
select **Receive setup and new texts after renewal**. You can also
select **Save this router**. Enter the device passphrase and confirm.
Keep the app open for up to seven seconds for confirmation and up to
seven more to receive setup or new texts. Each confirmed inbox can
receive while the others wait. Queued replies stay on the phone.
New texts stay unread until you open them.
If only some contacts respond, tap **Review pending confirmations** to
retry just the outstanding chats. After the first minute, ask the contact to
[retry renewal confirmation](../wobbegong-secure/README.md#retry-a-missed-renewal-confirmation)
and tap **Check for confirmation** before the retry deadline. The original
desktop can stay off. For private exchange,
choose **Finish renewal** with the contact’s code before the displayed
deadline. If the phone shows **Ready to send**, choose **Write a message**.
If setup is still pending, **Review renewed inbox** prepares **Check inbox**
for that contact and router. With retained replies, **View queued replies**
opens a local review. **Receive only** keeps them queued and **Check inbox**
can send them. Each action requires a fresh passphrase entry and consent.
Emulator checks covered both ways to finish renewal, **View queued
replies** after a missed confirmation and collecting two confirmations
together. Selecting **Review renewed inbox** for a single chat still
needs a direct Android check.

On builds offering **View queued replies → Renew and keep unsent replies**,
review the texts and confirm renewal before the old inbox expires. Complete
the confirmation on this phone by that same deadline to keep the replies.
Choose **Check inbox** to send them. If a reply is awaiting a receipt,
finish delivery before renewing.

If the original desktop shares this chat’s history, choose **Send
renewal request** on the phone. Keep the desktop unlocked and connected
to the same router. **Delivery unconfirmed** means you still need to
check the desktop. If the request is missing, retry with the same
contact, router and duration. The original deadline still applies.
On the desktop, choose **Approve and send renewal** and check the
device ID and duration. The contact needs to be connected to the same
router and choose **Accept received renewal**. If the approval is
missing, give them the private code for **Accept and send confirmation**.
If sharing is off or the retry fails, give the phone’s request code
privately to the desktop and choose **Approve my linked inbox** there.

Revocation takes effect at the contact when the signed notice arrives
or the grant expires. Apply the notice separately on the phone if
available. Existing copies remain saved. The router sees connection
timing. Choosing **Use Offline mode** instead disables inbox checks after
restart. Use the code exchange below on an offline profile.

### Check linked inboxes while the app is closed

This development test needs the [pinned x86-64 emulator build](#test-a-direct-connection-between-disposable-guests)
and an unmetered Wi-Fi connection without a VPN. The standard APK
does not expose this option. Use only disposable accounts. The router
can see the temporary inbox key, network address and timing.

1. For this test, start a separate private router in place of the
   ordinary relay in the direct connection instructions. Use an empty
   directory with an absolute path and a private numeric address with
   a fixed port. Restrict the listener to the two test guests.

   ```sh
   target/debug/wbgd --data-dir "$ROUTER_DIR" --relay --managed-router \
     --listen-addr "$PRIVATE_ADDR" --allow-pinned-remote-relays \
     --bootstrap-relay none --no-relay-discovery --allow-mailbox-copies
   ```

2. Build the lab APK with this router’s pin. In **Phone only** mode,
   if you just sent a reply with **After confirmed delivery** selected
   and the Android prompt is open, continue to step 3. Otherwise,
   choose **Receive only** to leave queued replies unsent, or **Check
   inbox** to retry them now. A reply submitted earlier can still arrive.
   To keep a new draft on the phone, use **Queue for next check** when
   writing it. Select one approved contact. Under **Check other inboxes
   too**, select up to three more approved on the same router.
   Leave history sync off and select **After this check, ask to save
   sealed copies**.

   For a group, look under **Keep checking while the app is closed**.
   All chats start selected. Check each full ID and access deadline.
   Uncheck any chat you only want to check now. For example, if one
   approval ends in ten minutes and another lasts all day, leave only
   the second checked for background delivery. Both chats still get
   the foreground check. The shorter approval then has no effect on
   the second chat’s background schedule. This choice applies once.
   To skip background checks entirely, clear **After this check**.

   Enter the linked phone passphrase and confirm.
   Every chat must pass the initial access and router checks. After
   that, if a chat you left unchecked fails to connect, you can still
   approve the selected chats in the Android prompt. Use **Recheck 1
   inbox · Receive only** to retry the failed chat separately. If a
   selected check fails, no prompt is offered for that group. Retry
   or change the selection. If Android requests notification permission,
   allow it and repeat the check after reopening the link.
3. Check that the inbox count in the Android prompt matches the
   chats you kept for background delivery. Tap **Close and
   check**. Leave the router and contacts running. With the original
   desktop closed, have each contact send a distinct text. On Android
   12 or newer the app asks for [expedited scheduling](https://developer.android.com/reference/android/app/job/JobInfo.Builder#setExpedited(boolean))
   for the first check only. It waits at least 20 seconds from your tap before
   contacting the router and checks the battery and approved Wi-Fi.
   If Android declines the request or the phone runs an older version,
   the app requests a 15-minute window after that initial delay.
   This does not extend inbox access. Android can delay or skip checks,
   so a short approval may expire before any check runs.
   After each successful check, the app asks Android to run the next
   one 30 to 45 minutes after completion. Android can still delay or
   skip it. Returning to the app cancels the schedule.
   The prompt warns if the earliest approval ends during the first
   scheduling window. To listen now, cancel and use **Receive only**
   with background checks off. When 20 seconds or less remain, the
   app closes the prompt and requires renewal for another schedule.
4. After an activity alert, disconnect the test router and tap the
   alert. On builds with the linked sign-in shortcut, the app opens
   **Use an existing account on this device** at the empty device
   passphrase field. On earlier builds, open that section yourself.
   The alert cannot choose a chat or submit the form.

   If **Read saved activity** appears, you can choose it with your
   device passphrase to read the oldest unseen text or linked reply.
   If more than one chat has activity, the phone waits for you to
   choose a chat. Opening a page clears both kinds of reminders on
   that page on this phone. This works offline and sends no receipt.

   To see the directory without displaying texts, use **Reopen saved
   link or renew expired request**. After you unlock, the phone lists the
   chats with newly saved texts and the count for each. A retry or
   receipt alone can trigger an alert without adding a shortcut.
   If you enabled [linked reply sharing](../wobbegong-secure/README.md#share-linked-replies-while-the-original-is-off),
   the phone lists newly saved replies from your other devices beside
   their chats. These replies do not increase the incoming unread count
   or trigger **Reopen and read new texts**. On builds with **Reopen and
   read linked replies**, use that button on the first unlock to open the
   oldest unseen reply if only one chat has any. Verify its contact ID
   and the **You · Another linked device** label. Opening the page clears
   its reminders, including incoming texts. If several chats have unseen
   linked replies, the phone should wait for you to choose a chat.
   To check the reminder separately on builds with **Read linked
   replies**, close and reopen the link before reading. The reminder
   should remain. Choose **Select chat**, check the full ID, enter your
   passphrase and tap **Read linked replies** to find the oldest unseen
   reply. Look for **You · Another linked device**. Earlier builds show
   the shortcut only on the first unlock. Use **Read saved copy** there.
   Receiving the same copy again should leave just one reply in the chat.
   If some sealed mail could not be read, you can still open the chats
   that succeeded. Check available storage and reopen the link to retry
   before access expires.
   On builds with **Reopen and read new texts**, you can choose that
   button when unlocking in **Phone only** mode. If just one chat has
   new texts, its first unread page opens immediately. Check the contact
   ID and the **New** label. If several chats have new texts, the phone
   leaves all of them closed until you choose one.
   On builds with **Reopen last chat**, open a saved chat, close the
   app and reopen it offline. Enter the device passphrase and tap
   **Reopen last chat**. Verify the full ID and latest saved page.
   A new text in another chat should keep its reminder. After removing
   the last chat locally, the shortcut should open the directory.
5. To open a listed chat, choose **Select chat**, check the full contact ID, enter the device
   passphrase again and choose **Read new texts** if available. The
   reader jumps to the first **New** label. Repeat with a fresh
   passphrase entry while the button shows a remaining count. **Read
   saved copy** opens the latest page. Opening a page clears only its
   new texts from the count. On builds from `752310bdddf5`, reopening the link
   restores remaining shortcuts. Earlier APKs show shortcuts only on
   the first reopening. The texts remain under **Saved conversations**.
6. Reconnect the router and check each inbox. Verify each text appears
   once in the correct chat and each contact receives its device receipt.

The app keeps each temporary tunnel key in memory. Time spent reviewing
the prompt counts toward the limit. Returning to the app or ending its
process clears the schedule. Access ends after eight hours or at the
earliest expiry among the selected inboxes, whichever comes first.

If a verified router drops the final response for one inbox, the phone
checks the remaining selected inboxes once, as long as the original
Wi-Fi, battery and permission checks still pass. An interrupted check
cannot clear an earlier alert. The phone never retries the failed inbox
automatically and schedules no further checks after a partial run. Other
errors, including a failed router handshake, stop the job immediately.
Reopen the link and choose **Receive only** to check again.

Android can relax scheduling constraints after a regular job’s
[deadline](https://developer.android.com/reference/android/app/job/JobInfo.Builder#setOverrideDeadline(long)).
At that point the app also requires Android to report that the battery
is not low. Low or unknown battery status stops that check. The same
approved unmetered Wi-Fi and a current grant remain mandatory.
The worker cannot switch to cellular or another Wi-Fi connection.
It checks one inbox at a time and saves up to 32 sealed envelopes in
120 KiB per inbox, in four separate slots. Later checks keep earlier
copies first, skip identical envelopes and add new ones while space
remains. An empty response keeps the activity alert if the phone still
has a current copy. All envelopes in a slot expire eight hours after
the first save. Reopen the link and check the router for any overflow.

The worker cannot unlock the vault, read text, send a reply or acknowledge
the router’s queue. A signed revocation or an expired grant prevents
the phone from importing the batch.

### Exchange offline texts on a linked phone

Use disposable profiles in a development build. This preview requires
manual transfers. The original account and the contact must already have
a verified conversation without a deletion timer. Use accurate clocks.
Paired browsers cannot use this feature.

1. On the linked phone, reopen your confirmed link. In the default
   **Phone only** mode, open **Linked inbox · Preview**, choose **Use
   Offline mode**, check the box to disable inbox checks, enter the
   separate device passphrase and tap **Restart now**. This disconnects
   the phone from the mesh. Reopen the link and choose **Offline texts ·
   Preview**.
2. Choose **Create a request** and enter the contact's full account ID.
   Check the IDs and confirm with the device passphrase. Transfer the
   encrypted code privately to the original account. The 15-minute
   window starts when you create the request.
3. On the original account, choose **Approve my linked device**. Select
   the verified contact, check the device ID against the phone and paste
   the request. Pass the approval to the contact. The desktop can now
   stay off for the rest of the session.
4. The contact chooses **Accept a contact’s linked device**, selects
   the original account, checks the device ID independently and pastes
   the approval. The contact sends first with **Create a text code**.
   On the linked phone choose **Read an incoming code**, enter the same
   contact ID and paste the text code. Repeat in either direction.

For steps 3 and 4 on Linux, use the [CLI and code conversion instructions](../wobbegong-secure/README.md#exchange-offline-texts-from-a-linked-device).
On Android, existing account holders select **Offline** in Mesh, save,
restart and unlock. Find **Offline texts · Preview** under **Account and
Vault → Approve a device or revoke a link**. Restricted profiles cannot
participate. Enter IDs before pasting codes. Changing IDs clears drafts.

**View recent texts** shows this session separately from regular chats.
**Get the last outgoing code** retrieves the same packet after a failed
transfer. Closing the panel or hiding the app clears the form. Copied
codes can remain on the clipboard. If the owner revokes the device,
deliver the signed notice to the contact for **Record a revocation** and
to the linked phone if available. Offline access can continue until
the notice arrives or the session expires.

### Return to Phone only after an offline exchange

1. Reopen the confirmed link on the phone. Under **Offline texts ·
   Preview**, choose **Return to Phone only**.
2. Confirm that you want to allow inbox checks, enter this device’s
   separate passphrase and submit. Tap **Restart now** and confirm
   the restart. The app locks and reopens.
3. Reopen the same link. Choose **Linked inbox · Preview → Check inbox**,
   select the contact and enter the same pinned test router. Confirm
   the check to collect waiting texts and retry pending replies.

Your device ID and saved history stay on the phone. The switch does
not renew an expired inbox. Each grant keeps its original deadline.
Offline text codes and inboxes use separate modes. Wait for an active
offline session with the same contact to expire before requesting a
new inbox.

This control is for linked phones without an account vault. It cannot
replace strict settings, join a managed mesh or reconnect saved routers.
It leaves the standard build’s loopback restriction in place.

## Connect a phone to a known Linux router

This foreground trial uses a separate phone account. It does not link your
desktop account or copy its history. Android keeps mesh connections on the
phone by default. To try encrypted chat over a trusted LAN or VPN, use a
build with **Router only** and a running [Linux router](../../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#set-up-a-router).

1. On the Linux router, run `wbg router fingerprint` as the service user.
   Keep the address and fingerprint handy. The router can see the phone’s IP.
2. Unlock or create your test account. In **Chats**, tap **Set up a router**.
   This suggests **Router only** without saving, searching or connecting.
   The default **Phone only** mode stays active until you save and restart.
   Leave the two-router requirement off for a single-router trial.
3. Tap **Save for next launch**, then **Restart now** and confirm.
   Restarting ends calls, clears unsent drafts and locks the vault. To
   finish first, cancel and use **Continue router setup** in Chats later.
4. Unlock and tap **Choose a router** in Chats. Under **Home relay**, enter
   the Linux computer’s LAN or VPN address, such as `192.168.1.50`. The
   default is TCP 19410. For a different port, enter an address such as
   `192.168.1.50:20000`. Tap **Set Home relay and connect** to request its fingerprint.
5. Compare the fingerprint with the one shown on Linux. Tap **Trust and
   connect** only if they match. Once connected, use **INV** to exchange a
   contact invitation with a second account using the same router.

**QR shortcut for steps 4 and 5.** In a Linux development build after
v0.1.4, run `wbg router invite --qr` on the trusted router. Before
unlocking the phone app, scan the terminal using a trusted offline QR
reader and copy the text. In Chats, tap **Choose a router**, then **Use
an invitation**. Paste the text and tap **Set Home relay and connect**.
The Home field shows just the address and confirms that the key is
included. **Change port** keeps the key. If you change the host, paste
its invitation or tap **Use a host** to check its fingerprint instead.
The code supplies the address, port and expected public key. If the key
matches, the app can connect without a separate fingerprint prompt.
This only connects the router. You still need a contact invitation.
Keep the clipboard and QR code private.

Someone connected to the router can also open **Mesh** and choose
**Copy router invitation** beside that saved router. If their browser
blocks automatic copying, the invitation appears selected on one line.
Use **Copy** before switching apps. Share it privately.

Create the contact code **after** connecting. In development builds the
invite screen also offers **Set up a router** when the phone is still
in Phone only. Review the suggested setting before saving.

**No router route** means someone using Router only cannot use this
code. Connecting later leaves it unchanged. Revoke that invite and
generate a new code. **Includes a router route** describes the code
and does not guarantee that the two routers can reach each other.
If the recipient sees
**This code has no usable route for Router only**, the sender should
connect, revoke the old code and generate a new one. Compare the contact
safety codes separately before exchanging private messages.

If a friend sets up a separate phone account under a name you recognize,
check which account you selected. The development client flags matching
names and shows a short account ID. Compare all 60 safety digits with your
friend over a trusted channel for each account. Verifying the desktop
account does not verify the phone. Retrying an old DM still sends it to
the original account.

On older builds, leave **Relay host** blank at signup. Open **Chats → NET**
to change modes or enter a router address. If **Restart now** is missing,
return to the Android home screen and reopen Wobbegong after saving.

Wobbegong stops the engine when you leave the app. On Android 10 and
later, switching to the other half of a split screen also locks the
development build, even while Wobbegong is visible. Switching ends calls
and can clear unsent drafts. When you return, unlock to reconnect to the saved
router. In development builds, if Router only has
lost its connection, tap **Review saved routers** in Chats. Tap **Reconnect
saved relay** to retry. If you disconnected or blocked the router, review
the reason before choosing **Resume** or **Unblock**. Opening the list
doesn't resume a connection or scan Wi-Fi. If the phone can't read its
saved keys, keep the app data and reopen Wobbegong.

To stop mesh connections, select **Offline**,
save and restart. Saving alone leaves the active connection unchanged.
The phone needs no inbound port forwarding. Physical
GrapheneOS testing is still pending.

### Find your first router on Wi-Fi

In the development build, select **Router only**, save, restart and unlock
as above. If you have no configured router, open **Chats → Choose a router → Search
this Wi-Fi once**. Check the interface and phone IP in the Android prompt.
On a trusted network, choose **Search once** within 15 seconds. Select a
result and compare its fingerprint with the Linux operator before connecting.

This sends one UDP 19410 broadcast on the phone's current Wi-Fi. Nearby
devices can see the phone's local address and use of Wobbegong. The packet
contains a random challenge and no account details. Replies expire from
the list after 30 seconds. The search never approves a router.

The search requires a single private IPv4 address on the default Wi-Fi
network. The search socket closes as soon as the scan finishes. While
suggestions are visible, Android watches the selected network for up to
30 seconds without repeating the broadcast. If Android reports a change
to that network, interface or address, the app clears the suggestions and
closes any open fingerprint review for that search. Start a fresh search
after switching networks. Leaving the app ends the check.
For a VPN, cellular connection, isolated Wi-Fi, or a network that blocks UDP,
use the operator's address instead. The interface choice applies to the search.
Subsequent TCP connections use Android's usual routing. No Bluetooth,
location access, background scan or push service is required.

## Try mailbox notifications

This opt-in development trial needs Android 9 or newer and a
[private router that allows checks](../../docs/ROUTER_LINKS.md#check-for-waiting-mail-without-collecting-it).
Keep one saved router in **Router only** mode. Use its private numeric
IP and pinned key. Restricted and managed groups are excluded from
this first trial.

1. Join a trusted, unmetered Wi-Fi network without a VPN.
2. Unlock the app and open **Account and Vault → Mailbox notifications**.
   If Android asks for notification permission, allow it, unlock again
   if needed and return here. Permission alone starts no checks.
3. Choose **Enable checks** for notifications alone. To receive a small
   encrypted copy as well, choose **Review copies → Save sealed mail**.
   Ask the router operator to [enable copies](../../docs/ROUTER_LINKS.md#let-a-phone-save-encrypted-mail)
   and restart the router first.
4. Leave the app in the background. Return to the same control and
   choose **Turn off** to stop early or before changing modes.

Android schedules occasional checks, roughly every 30 minutes for up
to eight hours. The schedule is temporary and does not survive a reboot.
Checks require the same active Wi-Fi connection, a stopped chat engine
and the same device and router keys. Android opens the socket on that
specific Wi-Fi network. If the connection drops, the check stops without
retrying on cellular or a different Wi-Fi network. If you reconnect or
change routers, turn checks off and enable them again. Battery limits,
Android restrictions, a disabled router or an outage can delay or
prevent an alert. This feature has not been verified on a physical phone.

The router sees the device key, address and check times. A generic alert
can mean a message, a receipt or a retry. The worker uses no Google push
service. The worker never unlocks the account or acknowledges mail.
Calls still need the foreground app. A quiet phone cannot confirm that
the queue is empty.

While checks are scheduled, unlock and reopen **Mailbox notifications**
to see the latest result. Both positive results use the same generic alert.

- **Sealed copy** means a batch was on this phone at the last check.
  Unlocking may already have processed it, even offline.
- **Activity** means the router reported waiting mail. Connect to collect it.
  If you requested copies but none was confirmed, the first item may have
  been too large.
- **No waiting activity** describes the router at check time. **Unavailable**
  means the check could not tell. Check Wi-Fi and router support.

The app keeps one result privately, without names, times or counts. It
clears that result when you turn off checks, start a new schedule or the
app detects that the schedule has ended.

### Open saved mail without the router

With **Save sealed mail**, a check can keep the first 32 queued envelopes,
up to 120 KiB, on this phone. The phone opens eligible direct messages
and receipts when you unlock, even if the router has since gone offline.
Large envelopes, split messages and other activity may still require
reconnecting. The router keeps its own copy for normal collection.

Only one batch is kept. A newer batch may replace it. The phone discards
copies older than eight hours on unlock. Turning off checks stops new
requests and leaves the existing batch for the next unlock. Removing or
changing the saved router can make that batch unusable.

## Exchange a message offline

Development builds can transfer a queued text DM or delivery receipt as
one encrypted line. Both people need a verified contact and an established
DM conversation. Exchange a message while connected first. On each device,
choose **Offline** in Mesh with strict routing off, save, restart and
unlock. This feature is unavailable in restricted or managed networks.

1. Send plain text while offline. On the queued message, choose **DM code**
   and **Create encrypted code**. Choose **Copy code** and transfer the
   entire line privately. A [Linux contact can use the CLI](../../docs/TRANSPORTS.md#offline-message-codes).
2. In the sender’s DM, the recipient opens **Inspector → Security →
   Import offline DM or receipt**, pastes the code and chooses **Import
   code into this DM**.
3. On the received message, choose **Receipt code**, create the code
   and return it to the sender. The sender imports it in the same way.
   The receipt confirms delivery only. A normal read receipt may go out
   when you reconnect.

Use unedited text up to 32 KiB without replies, previews or attachments.
Both transfers must finish within seven days of sending. A message already
queued for a router tunnel must take that route. Copying the line cannot
confirm delivery. Closing the dialog clears the field. Clipboard history,
other apps and synced devices may keep the code. Disable sync if necessary
and clear your clipboard after the handoff. Anyone with the code can see
its size. You cannot recall a copy someone already has.

## Limit storage and transfers

Unlock, open **Account and Vault** and expand **Storage and transfers on
this device**. Save each limit separately. They apply immediately and survive
restarts.

- **Encrypted media** starts at 256 MiB. Lowering the limit keeps existing
  files. New saves need space below the cap. Other vault data and database
  overhead use additional space.
- **Routers per new attachment** starts at one. Set zero for local storage
  only. Recipients may then be unable to open your files. Sending a file can
  use the first router on mobile data. Extra copies are attempted only while
  optional transfers are allowed. Development builds recheck this
  permission before each extra part, including after a wait for the vault.
  A part already sent can still reach the router.

If a saved value is damaged, the app still lets you unlock your vault.
It uses 1 MiB for a damaged storage limit and switches off automatic
router copies for a damaged router limit. Existing files stay in place.
Choose a replacement under **Storage and transfers on this device** and
tap **Save storage limit** or **Save router limit**. Each warning clears
after you save that setting.

Queued offline saves and scheduled repairs pause when the app closes or
conditions become unsuitable. Saved parts are kept. To resume, keep the app
open on Android 10 or later, charge to at least 60%, turn off battery saver
and let the phone cool down. The active network must have validated internet
access and be unmetered, noncellular and free of roaming. The app cannot
verify the underlying network for a VPN, so optional transfers pause on a VPN.
Android 8 and 9 lack the required thermal reading.

If the panel says **Optional transfers paused**, tap **Why paused?** in a
development build. Android shows the current reason, such as Battery Saver
or a metered connection. If the reading is missing or stale, wait for a new
one. Use **Refresh status** to update the panel. Opening the explanation
does not change any settings. Explicit messaging, playback and manual
repairs can still use data.

In development builds, when optional transfers are paused, a video you
open requests one part at a time per stream. It waits for a router to
answer or time out before trying the same part elsewhere. This can make
playback slower. Requests already sent may finish. The player can still
request the whole video, and seeking can start another request. To avoid
mobile data for playback, use **Play saved video** on a local copy.

The app uses Android's network state permission to check the connection.
The reason stays in Android. Only an allow or pause signal goes to the local
engine. If the signal stops, permission expires within 15 seconds.
The app provides no background
router or storage service for other people.

## If you are unsure of your passphrase

**Stay in Wobbegong if your vault is open.** Switching apps or choosing a
file locks it. Open **Account and Vault → Recover access → Check passphrase**.
Enter the passphrase and tap **Check passphrase**. A wrong guess keeps the
vault open. You can try again without switching apps.

On the locked screen, open **Recover access**. Check that you are using
the original phone and Android user profile. Keep Wobbegong installed
and leave its app storage intact. Clearing storage or uninstalling can
erase the only copy of this account.

This trial uses a separate phone account. The desktop cannot unlock it,
reset its passphrase or revoke it if the phone goes missing. Warn trusted
contacts privately through another channel if someone else may have access.
If you start over, verify the new account with each contact again.

## If Wobbegong cannot start

In development builds of **Wobbegong Test** and **Wobbegong Trial**, tap
**Try again** on the error screen. This restarts the installed app’s local
engine once. Unlock your existing vault when prompted. Retrying does not
check for updates or download an APK.

If the screen still cannot load, check that your system WebView is enabled.
Keep Wobbegong installed and leave its app data intact to protect your vault.
On the signed trial, **Version & updates** is also available from this screen.

## Update a signed trial

The trial channel needs a published, signed APK before the first install.
No Play Store or Google services are required. In **Wobbegong Trial**, choose
**Version & updates** on the unlock screen or in **Account and Vault**.
With an open vault, the app asks before leaving chat. **Cancel** keeps
your session open. **Check passphrase** takes you to the check inside
your vault. If you are unsure of the passphrase, check it first.
**Continue** stops the chat engine, locks the vault, ends calls and
clears unsent drafts.

From the unlock screen, the version screen opens directly. You can also
use the button on the startup error screen or long-press the launcher
icon after the first launch if your launcher supports shortcuts.

The screen shows the installed version and build number without going online.
Tap **Check for updates** to download the universal APK from GitHub. This uses
network data and exposes your IP address to GitHub. The app makes no update
request until you tap the button.

The updater accepts only a newer version of the same package signed by the
current certificate. It checks the downloaded APK itself, then asks Android
to install it in place. If prompted, allow Wobbegong Trial to request installs
and confirm the update. You can turn the permission off again in Android
settings. Reopen the app and unlock your existing vault.

### If an update stops

**Keep the installed app and its data.** Uninstalling or clearing app data
can erase your vault.

| What happened | What to do |
| --- | --- |
| Signed trial APK unavailable | Wait for the publisher to make a signed build available. |
| Temporary download limit or interrupted download | Check your connection and try again later from **Version & updates**. |
| Approval cancelled or timed out | Reopen **Version & updates** when you can finish the Android confirmation. |
| Install settings unavailable or blocked by policy | Check the device’s installation policy with its administrator. Leave restrictions in place. |
| Insufficient storage | Free space outside Wobbegong and try again. |
| Incompatible build | Ask the publisher for a build that supports your device and Android version. |
| Conflicting package, invalid APK or unfamiliar signer | Stop. Confirm the package name and signing certificate with the publisher through an independent trusted channel. |

If the app cannot open and device policy permits, Android can install a
newer APK over the same app with the same signer. Independently verify
the publisher’s package name and certificate before a first or manual install.

Wobbegong Trial (`org.wobbegong.android.trial`) installs alongside Wobbegong
Test (`org.wobbegong.android.test`). Each keeps its own signer and private
vault. Keep your existing Test app if you have data there. Installing the
trial does not migrate or link your account.

## Build on x86-64 Linux

Use JDK 17, Rustup, Python 3.10 or newer, Git, Make, Perl, and the Android SDK
command-line tools. Set `ANDROID_HOME` to your SDK directory and accept the Android SDK
licenses on the build host. From the repository root, run:

```sh
sdkmanager --sdk_root="$ANDROID_HOME" \
  "platforms;android-35" "build-tools;35.0.1" "ndk;28.2.13676358" "platform-tools"
rustup target add --toolchain 1.91.0 aarch64-linux-android x86_64-linux-android
python3 clients/wobbegong-android/build.py --sdk "$ANDROID_HOME"
```

The build and Java checks use ZXing Core 3.5.4 for local QR decoding.
They fetch the JAR from Maven Central when needed. For offline builds,
place it at `target/android-deps/core-3.5.4.jar`. Both paths check the
size and SHA-256 pinned in `build.py` before compilation.

The script uses Cargo's lockfile, compiles the Android Activity, packages
and verifies a debug-signed APK, and prints its path under `target/android/`.
Every packaged engine must contain the UI assets from the current checkout.
The APK contains `assets/wobbegong-build.json` with the full source commit,
UI digest, target architectures, and build tool versions. Direct builds with
tracked changes are labeled `-dirty`. The build compares tracked source and
UI contents before publishing the package and discards it if they differ.
Track app source and resource files before building.
To build for the x86-64 VM only, append `--abi x86_64`. For ARM64 devices
only, append `--abi arm64-v8a`. The pipeline keeps its test signing key in
`target/android-signing`. Reuse that key to update an existing installation
while keeping its vault. Treat CI artifacts as independently signed test
builds unless the signing key is the same.

For repeated development checks on a four-core x86-64 emulator host,
batch the changes and reuse the same checkout, target directory and
compiler settings. Switching profiles can rebuild every dependency.
This command scopes the faster settings to one test build.

```sh
CARGO_PROFILE_RELEASE_OPT_LEVEL=1 CARGO_PROFILE_RELEASE_LTO=false \
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  python3 clients/wobbegong-android/build.py --sdk "$ANDROID_HOME" --abi x86_64 --jobs 3
```

Use the standard profile for trial and release builds.

## Prepare a signed trial APK

Use a clean committed checkout, the same SDK and both ABIs. The publisher
provides an existing keystore outside the checkout, its alias and an
independently recorded certificate SHA-256 fingerprint as 64 hex digits.
Supply the store password through the build environment as
`WBG_ANDROID_STORE_PASSWORD`. If the key has a separate password, also set
`WBG_ANDROID_KEY_PASSWORD`. Keep passwords out of shell history and Git.

Set the keystore path, alias and fingerprint from the publisher's configuration.
The example version and code are illustrative. Assign a new, strictly
increasing numeric code to every update, including a build reverting a faulty
change. The original debug build used code 1.

On the first build, an empty output directory needs no previous APK.
For updates, keep the last trial APK in the output directory or add
`--previous-trial-apk /path/to/published/wobbegong-android.apk`
to the command below. Use this option on a fresh build host. The build
checks both copies when present. It verifies each signature against the
publisher fingerprint, reads the signed package and version inventory,
and requires a higher build number. Keep the actual APK with its
CycloneDX inventory because the inventory alone lacks the build number.
The check is local and cannot see releases you did not supply. To retry
publishing an unchanged build, reuse the verified APK.

```sh
python3 clients/wobbegong-android/build.py --sdk "$ANDROID_HOME" \
  --trial-version 0.1.3 --version-code 2 \
  --keystore "${WBG_ANDROID_KEYSTORE:?Set the external keystore path}" \
  --key-alias "${WBG_ANDROID_ALIAS:?Set the publisher key alias}" \
  --cert-sha256 "${WBG_ANDROID_CERT_SHA256:?Set the expected signing certificate digest}"
```

The build verifies the signed APK against the expected certificate before
writing `target/android/wobbegong-android.apk` and its inventory. It does not
publish anything. The updater looks for `wobbegong-android.apk` on the
`android-trial` release of `bouldinnathan/Wobbegong`. Keep that trial asset
separate from the default Linux release. Only the trial manifest requests
permission to install updates. Normal test builds keep their debug signer.

Run the signer, manifest and Java policy checks locally with the SDK configured.
These checks need no signing secrets and do not install an app.

```sh
python3 -B clients/wobbegong-android/test_updates.py
```

Before promoting a build, verify an interrupted download, a canceled Android
confirmation and an in-place upgrade on a real GrapheneOS device. Confirm
that the original trial account and messages reopen afterward.

## Test a linked inbox on a disposable x86-64 emulator

Use a fresh emulator without either test package installed. The default run
creates four disposable Linux accounts, starts a loopback router and installs the
debug app plus a separate instrumentation APK signed with the same debug
key. The driver uses the installed WebView without enabling browser debugging.
The test removes its own ADB reverse mappings and both packages on exit.
An interrupted test can leave packages behind. Keep real profiles out of
this environment.

Use the [Android build setup](#build-on-x86-64-linux) above and build with
`--abi x86_64`. Install Python Playwright with Chromium, Python
`pexpect`, ADB and `zbarimg`. Run the following on the Linux test host with the emulator’s
explicit ADB serial and the path printed by the debug build.

```sh
cargo build --locked -p wbg-daemon --bin wobbegong --bin wbg --bin wbgd
python3 clients/wobbegong-android/tests/linked_inbox.py \
  --serial "$ANDROID_SERIAL" --sdk "$ANDROID_HOME" --apk "$TEST_APK"
```

Add `--linked-replies` to check
[linked reply sharing](../wobbegong-secure/README.md#share-linked-replies-while-the-original-is-off).
This run links a Linux profile and the phone to the same original account
and uses one verified contact. Both devices import the updated device list
and request the 15-minute sharing option. The original and contact approve
each inbox separately. The original then exits. The test stops the phone
after it sends, receives the copy on Linux and sends a reply from Linux.
It stops Linux before restarting the phone. The phone should show both
replies as outgoing exactly once, including after a second receive-only
check. The contact and reopened original should each show both texts once.

Use `--linked-replies --full-day` to approve 24 hours on Linux and
24 hours plus 15 minutes on Android. The contact checks that both
devices show the earlier deadline for copying replies. This checks the
chosen permissions immediately. It does not wait for expiry. After the two-way exchange,
the original revokes the linked Linux profile. Use the earlier approval
to prepare a device-list-only update, leaving both local texts intact.
On the phone, **Review affected inboxes** should offer receive-only access and
renewal, with sending paused. Renew for 24 hours without reply sharing,
then check that the original and the contact each receive the next
Android message once.

For the same two linked devices and a second verified contact, use
`--linked-replies --full-day --mixed-activity` with the local ADB
reverse router. The second contact accepts a separate preview inbox.
Only the first chat shares replies. While the phone and original
desktop are stopped, Linux sends a reply and both contacts send texts.
The driver removes the test router mapping. Both checks must fail.
**Recheck 2 inboxes · Receive only** must keep the selected contacts
and router, clear consent and ask for the device passphrase. The driver
selects the longer wait and restores the mapping two seconds into it.
The phone must receive both chats without another submission.
**Show the summary only** for
the first chat must report both kinds of activity without displaying
texts or clearing reminders. The phone restarts and the driver removes
the router mapping before choosing **Read saved activity**. Both chats
must stay closed until selected. **Read oldest activity** in the first
chat must focus the Linux reply and leave the second chat unread across
another restart. Send a second reply from Linux. With the unread
second chat listed first, choose **Read unseen replies from my other
devices if only one selected chat has them**. Only the first chat
should open. Check the linked reply label and the other chat's reminder.
Send a new text to the first chat. Check both inboxes
with the unread second chat listed first. Choose **Read oldest activity
in** for the other contact. Its saved page should open, and **Reply in
this chat** should keep only that conversation above a blank draft.
After another restart the other chat must still be unread. Reconnecting
must preserve a single copy of each text.
Checking the second chat with **Read oldest activity** must open its
first new text without showing anything from the first chat.
After removing the Linux link, check each chat separately. The shared
chat should offer receive and renewal while sending is paused. The other
chat should still offer **Write a message**. Renew the first inbox and
confirm the next reply arrives once on the original and contact desktops.

Add `--interrupt-waits` to the mixed activity run to test two connection
losses. Use the disposable loopback router. The driver stops it twice
and checks that its address and public key stay the same after restart.

1. Send from Android with **Send and wait**. Once the contact receives the
   reply, interrupt the wait. Android must keep the delivery confirmation.
   **Recheck 1 inbox · Receive only** must prepare a blank, receive-only
   check. Confirm again and verify one copy on each device.
2. Let the first chat receive a text and a linked reply while the second
   is quiet. Interrupt the remaining wait. The summary must report one
   completed check. Recheck only the second chat with fresh consent,
   collect its new text and leave both chats closed until selected.

The GrapheneOS 17 emulator passed the 15-minute check with debug APK
`24c571726cf8`. APK `bb84006a538b` passed the unequal day windows and
[recovery after removing a device](#resume-sharing-after-adding-or-removing-another-device).
After a restart and repeat check, Android showed **You** on its own
reply and **You · Another linked device** on the Linux reply.
The phone retained both texts once across a restart, a device-list-only
update and renewal. The contact and original each received the next
message once. Both runs used matching Linux apps, ADB reverse and one
Linux host for the router and desktop profiles. Physical devices and
independent networks still need verification.

The default foreground test queues three replies with the contact offline,
force-stops the phone app and reviews the queue after restart. It
edits the last text and removes the middle text. When the contact comes
back online, **Receive only** should collect the contact’s new text and
hold both replies. After **Check inbox**, verify each reply once on the
phone, the contact and the reopened desktop. Neither desktop should
receive a superseded draft.

Use `--routed-approval` without `--share-multiple` to check setup
recovery, the offline queue and the saved reader in one run. The
ADB reverse test disconnects its router mapping and closes the
original desktop app before the first request. After both
apps restart, the desktop checks that no matching request arrived.
The phone uses **Review request retry** with the original duration.
The driver checks both inbox deadlines and the two chat shortcuts.
After a reply and a forced restart, **Reopen last chat** should show
that reply once. **Read new texts** should still find the new text
from the other contact. The driver also queues the first reply
without connecting and edits it after another restart. The contact
and original desktop should each receive
only the corrected first and last replies, once each.

GrapheneOS 17 emulator build `2026122100` passed this run with debug
APK `446b679408d1` and Linux clients from `479390bb4c59`. The request
retry reached the original after both apps restarted. The last chat
opened with one passphrase and left the other chat unread. Queue
editing, desktop catch-up, renewal, paging and revocation passed.
The test used ADB reverse. The original desktop app was closed during
the exchange and its host stayed on. This run covered retry before
the approval deadline. It did not cover renewal after missed approval
or multiple expired replies.

Without `--share-multiple`,
the test holds back an export for the second chat until the original
desktop is off and the phone has sent and received newer texts. The
import should show all four texts once, in order, without enabling
shared history. The default run also fills one
page with 50 newer texts, opens the older saved page and returns to the
latest page. Each page change requires the linked passphrase.

Append `--camera` on an emulator with a working rear camera. This grants
camera permission to the disposable app, taps the scan controls and
checks that the preview gets frames and stops on backgrounding. The
separate driver passes the desktop QR images to the installed decoder
and checks the resulting fields before confirming. It scans approval
and account ID separately and checks that comparison starts unchecked.
On the standard two-contact run with `--share-multiple`, it also opens the encrypted
copy on the original desktop, steps through each QR code and checks
that the phone assembled the entire copy before entering the passphrase.
The standard two-chat camera run uses a longer message to exercise
all sixteen parts of shared history. The group renewal run keeps the
four-part example. A physical phone is still needed to check focus and
hands-free paging from the desktop screen.

Append `--routed-request` to send the signed renewal request through the
shared history route in step 5. The driver stops the original desktop,
sends once and force-stops the phone app. It reopens both, retries with
the same deadline and checks that the original rejects a mismatched
duration. Restarting the desktop must preserve the waiting request.
The driver receives only the displayed deadline and a success flag
from each send. The owner still approves the request explicitly.

Append `--routed-renewal` to receive the confirmation through the pinned
router in step 5. Both flags can be used together. The
phone checks before approval and must time out with the renewal still
pending. The driver then force-stops the app and removes its mappings.
The original desktop approves and exits. The contact accepts, sends the
confirmation through the router and queues a text while the phone app
is stopped. After restarting, the driver selects **Check for confirmation**
and gives fresh consent. It never reads or passes the confirmation code.
The phone must receive the queued text once and deliver a reply. Omit
`--routed-renewal` and `--routed-approval` to exercise lost-code recovery.

With `--share-multiple`, the driver copies two of three verified contacts
and checks that neither chat has texts or sync permission. It then requests
both histories in one encrypted transfer and saves a router for one inbox.
With the original offline, it reviews a history-only follow-up for both
chats. In the ADB reverse test it removes only the app’s router mapping
while composing a reply in the checked conversation. It verifies local
queueing, reviews the retry and restores the mapping before restart.
After a forced restart it checks that only that contact offers the
saved router. The queue reminder must distinguish editable drafts from
a reply awaiting a receipt without showing their text. **Receive only**
checks both inboxes with **Read new texts if only one selected chat has
them** enabled. The new text must appear once in the right chat.
Neither held reply may reach the contact until a separate **Check
inbox**. The driver then removes the saved router.
After the desktop reopens, one history check must
update both conversations. The driver reads each saved copy separately
and checks for missing, duplicated or misplaced texts. A second restart
must recover both chats as a group. The driver reviews the selection,
confirms with fresh consent and forgets one history address. The phone
then starts **Receive only** with shared history and **Wait for changes**.
The desktop sends a new text after nine seconds, past the ordinary
inbox window. The phone must show it once and clear the history options.
After the desktop
revokes the phone, a sync must lock the link before the driver supplies
the signed notice for local cleanup. Reopening must keep the link locked
and hide the cleanup form.

Use `--recover-manual` on its own to start with a recent copy and
switch to a two-page private transfer without a history subscription.
The first page must keep the earlier text and warn about pending edits
or deletions. After a restart, **Read or continue** selects the chat
without showing texts. The driver opens the saved copy, clears the view
and requests the next page. With ADB reverse, the driver disconnects
the test router during this step. The final copy must contain all 11
texts once, in order.

Use `--recover-history` to check recovery and updates across restarts.
It reopens the original request from **Continue pending update** after
a forced restart. Add `--camera` to decode the desktop router invitation
in the installed scanner and use the scanned address for the first sync.
The desktop switches between the encrypted copy and router invitation
in both directions. Only the selected QR code should be visible.
It shares two of three verified chats and saves the router during a
seven-second sync. Each chat is large enough to require another sync.
The phone prepares a private continuation for the first chat and leaves
it pending. After a forced restart the driver reviews the unfinished
group, selects the 30-second option and checks for fresh consent and
the passphrase. It resumes both chats and checks that the option resets.
Once the first chat advances, the obsolete request must disappear.
The phone requests a contacts-only update and sets it aside. While
**Wait for changes** is active for the first chat, the original desktop
renames that contact and sends one more text. After another restart,
the phone imports the delayed copy. The driver checks that the new name
survives and that the first chat contains 16 texts and the second 15,
each in order and with no duplicates. It opens **Set up 2 inboxes** to
check both selected contacts without sending a request.

The second contact then sends 101 texts to the original desktop. A group
history sync with **Read new texts or linked replies if only one selected
chat has activity** should open the oldest new text on page three. The
phone has no inbox grant. In the ADB reverse test the driver disconnects
the router before choosing **Browse saved pages**. The phone must keep
the second chat selected and show 100 unread texts. After **Continue
in this chat**, the driver supplies a fresh passphrase and dispatches
Enter in the WebView. It must open the middle 50 texts on page two.
**Newer saved texts** must open the last 50 on page one. Returning to
page two must leave all 101 marked as read.

The earlier recovery check ended before offline paging. It passed on
the GrapheneOS 17 emulator (build `2026122100`) with the x86-64 debug
APK and Linux desktop from `0e52b8b5d4e9`. It used ADB reverse and
supplied the desktop’s 16 QR
images to the installed scanner. Physical camera focus and delivery
without ADB remain separate checks.

Use `--restore-link` alone with the required serial, SDK and APK arguments
on a clean disposable emulator. The driver opens two shared chats and
stops the app. Before launching the next activity, the test APK copies
the closed encrypted database inside the app’s private storage. The
original desktop revokes the phone, and history sync delivers the notice.
The driver stops the app again and restores only the old database,
leaving the encrypted withdrawal in place. It disconnects the test
router and tries **Reopen last chat**. The phone must show the lock
without revealing messages.

The driver then clears the withdrawn profile with consent, compares the
fresh ID, restarts, tries the old approval and requests a new approval.
The desktop returns only one of the two chats. The check requires the
old ID to remain revoked and the new profile to have no continuing
history or inbox grant. This tests a database restore on the same
installation. Restoring the whole device can also roll back the notice.

The restore and re-enrollment check passed on the GrapheneOS 17 emulator
(`2026122100`) with x86-64 debug APK `5a7c5b18d965` and Ubuntu desktop
clients from `87605a8a71ad`. It used ADB reverse and the private test
driver. The phone rejected the old approval after a cold restart.

Use `--restore-profile` alone with the required serial, SDK and APK
arguments on a disposable emulator. The test first delivers a phone
reply and saves the entire stopped app vault inside the installation.
The owner revokes the phone. After the phone locks and the owner has
no pending contact notice, restart both desktops and send a new text
from the contact. Restore the saved vault, including the old permissions,
before the inbox expires. The phone must show the old conversation,
miss the new text and leave its own new reply pending. Neither desktop
may receive that reply. Syncing shared history must lock the device
again, and **Reopen last chat** must stay locked after an offline restart.
Uninstalling the fixture removes both copies of the vault.

This passed on GrapheneOS 17 emulator build `2026122100` with x86-64
debug APK `5a7c5b18d965` and Ubuntu clients from `87605a8a71ad` over
ADB reverse. The check restored the app vault within one installation.
Restoring a complete physical phone backup remains unverified.

Use `--recover-setup-pair` alone with the required serial, SDK and APK
arguments to test two shared chats over ADB reverse. The driver interrupts
both setup requests, restarts the app, retries the original requests and
checks that the desktop sees one per chat. It stops the phone app until
the 15-minute approval deadline passes. The phone requests fresh
approvals together, restarts and retries both renewals. The desktop
must still show one renewal per chat with unchanged deadlines. After
the original desktop app closes, each contact must approve independently.
The phone must require an explicit tap to use the matching history
router and fresh consent to receive both confirmations and one new
text per chat. Allow about 20 minutes for the run.

Use `--history-inboxes` alone with the required serial, SDK and APK
arguments to check two active inboxes without saving either inbox
address. The driver saves the history router for both chats and closes
the original app. It sends a direct reply in one chat and disconnects
the test router to queue a draft in the other. After restart, **Receive
only** must collect texts in both chats without releasing the draft.
The driver disconnects the router again to read and edit the draft.
**Review send** must show only the revised text. The driver taps
**Keep queued**, reopens the queue with the matching history router
and adds a second reply, all offline in the same sign-in. It taps
**View queued replies** directly after saving the follow-up. The final
preview must show both replies in order with fresh consent and no
additional chats or history sync. After reconnecting, the driver
confirms **Send reviewed replies**. The contact and the reopened
original desktop must receive both texts once, in order, in the right
chat. Neither may receive the discarded wording.
**Renew 2 inboxes** must deliver one request per chat. This check stops
before approving those requests.

Add `--interrupt-send` to `--history-inboxes` to close the contact app
and stop the disposable router during the reviewed send. The phone must
show one reply awaiting a receipt and one unsent draft. After restarting
the same router and contact, the driver checks that only the first reply
arrived from the router’s mailbox. **Recheck 1 inbox · Receive only**
must confirm that reply and keep the second draft on the phone.
**Review send** must show only the remaining draft and require fresh
consent. After sending it, the contact and original desktop must each
show both replies once, in order.

Add `--switch-saved-routers` to `--history-inboxes` to change shortcuts
while the draft is still queued. Without reopening the link, the phone
saves both inbox routers and forgets one history address. The original
desktop returns to send a text. The phone uses **Use matching inbox
router** to sync both chats, saves both history addresses, then forgets
both inbox addresses. After the desktop closes again, the phone must
receive through **Use matching history router** without a duplicate or
an outgoing draft. Each action requires fresh confirmation.

Both options together passed on the GrapheneOS 17 emulator (build
`2026122100`) with debug APK `7bbad54663e1` and Ubuntu clients from
`87605a8a71ad`. The phone edited, cancelled the send and added a
follow-up while disconnected. After confirmation the phone, contact
and reopened desktop showed the two replies once, in order. The desktop
recovered all eight expected texts in the correct chats and received
both renewal requests. The original app stayed closed during delivery.
One Ubuntu host ran the clients and router with ADB reverse. The direct
review button beside the queue result was added after this APK.

Use `--renew-across-expiry` alone with the required serial, SDK and APK
arguments to check two active inboxes. The phone requests one-day
renewals, then stays stopped until the original 15-minute previews
expire. After restart, the phone must explicitly choose the matching
history router to retry both requests without extending their deadlines.
The owner forwards the renewals and closes the app. Each contact
accepts separately and sends a text. The phone checks both confirmations
without opening messages, restarts, then receives both texts. A second
check must show each text once in its own chat. Allow about 20 minutes.

This passed on the GrapheneOS 17 emulator with debug APK `5a7c5b18d965`
and Ubuntu clients from `87605a8a71ad` over ADB reverse. The original
app was closed during delivery. Its host stayed on. The phone had saved
both inbox addresses before requesting renewal. The shortcut for
starting a renewal with only a saved history address needs a newer APK.

Use `--recover-expired` alone with the required serial, SDK and APK
arguments to check three chats in one real 15-minute wait. Two
contacts go offline before the phone queues a reply to each. Neither
desktop approves the third chat’s day-long request. After a forced
stop, the phone must group only the first two chats for history
review. Syncing without matching receipts must leave both warnings
in place. Renew the third chat through the original desktop. The
contact must explicitly choose **Start inbox and confirm**. Check
both directions with the original app closed and verify the reopened
desktop receives one copy of each text.

This passed on the GrapheneOS 17 emulator with debug APK
`446b679408d1` and Linux clients from `085b9df` over ADB reverse.
Each expired chat showed one unconfirmed reply. The third chat had
no warning. The original app stayed closed during the exchange and
its host stayed on. This run used the directory to renew access.
The newer saved-page recovery controls still need a direct Android check.

Add `--expire-reply` to a foreground `--share-multiple` run to test a
real expiry. This adds up to 15 minutes. The second contact and the
original desktop close before the phone queues a reply. The driver
force-stops the phone app and waits until the second inbox expires,
without changing a clock. After restart, **Delivery unknown** must
show only that contact and offer no retry. Syncing unrelated history
must leave the warning in place. The first inbox has already renewed
for a day. The driver then checks that the original desktop can lock
the link through the first chat’s independent history permission.

Use `--share-multiple --review-expiry` to keep the phone app open
through that same deadline. The driver adds an unsent draft behind
the reply awaiting a receipt and leaves an edit unsubmitted. At expiry,
the preview, edited text, passphrase, consent and retry controls must
clear. After a forced restart, the phone must still warn about the
unconfirmed reply. Choose one expiry mode per run.

The GrapheneOS 17 emulator (build `2026122100`) passed `--review-expiry`
with debug APK `3646a34fb0d1` and Linux desktop `0e52b8b5d4e9` over
ADB reverse. The editor cleared at the real deadline. The delivery
warning survived a restart and an unrelated history sync. The signed
revocation locked the phone again after restart.

On the Android 17 GrapheneOS emulator the x86-64 debug APK from
`dc46682e9681` passed `--expire-reply` over ADB reverse. The app stayed
stopped through the real 15-minute deadline. After restart the warning
showed one contact, no reply text and no retry. History sync left the
warning in place. The signed revocation cleared the shortcuts and
locked the link across another restart. This run renewed the first
inbox immediately and did not test a full day offline.

Use `--routed-approval` for first inbox setup and renewal. This enables
`--routed-request` and `--routed-renewal`. In step 2 the phone requests
an inbox over the first conversation’s shared route. The original desktop and contact each
reject the wrong duration before confirming. The phone returns only a
success flag to the driver. The second inbox uses private codes by
default. In step 5 the contact restarts before accepting the renewal.
Neither routed step copies inbox codes.
Linking the device and sharing the first history page still require
private transfers.

Combine `--share-multiple --routed-approval` to request both inboxes
together. Verify that the phone prepares a group check with fresh
consent. On the original desktop, review both requests and handle the
second contact first. Each contact must accept independently. Before
renewal, queue a reply without sending it. Use **Renew and keep unsent
replies**, restart the app and finish renewal before the first deadline.
Confirm that the renewed inbox shows the new deadline, that the reply
remains editable until the next check and that the intended contact
and original desktop each receive one copy.

To renew both inboxes together, add `--group-renewal` to
`--share-multiple --routed-approval`. Use separate runs for missed
signals and short expiry. The group run checks the following steps.

1. On the phone, open **Set up shared history** after linking. Share
   two chats and save their common history router. After syncing, choose
   **Set up 2 inboxes** and verify the selection without sending. Reopen the link.
   Choose **Set up 2 inboxes** in the directory. Verify both IDs and
   the saved router. On the original desktop, choose **Review requests by device** and
   select the approved phone. Approve the two chats separately, starting
   with the second contact. Each contact must accept its own request.
2. Close the original app and stop the phone app before the second
   contact accepts. Reopen the phone link. Under **Finish inbox setup**,
   choose **Review setup for 2 inboxes** and verify both IDs. Choose
   **Use matching history router** and check that it clears earlier
   consent. Confirm **Receive only**. Check that each inbox becomes
   ready and the waiting text arrives only once.
3. Leave one chat unread. Restart the phone app and choose **Reopen
   and read new texts**. One passphrase entry should open that chat
   and mark its new text once.
4. Save both inbox routers and reopen the link. With both reply queues
   empty, choose **Renew 2 inboxes**, confirm and stop the phone app.
   Approve each renewal on the original desktop and close it before
   the contacts accept. Restart the phone app, choose **Review 2
   confirmations** and check that removing a chat clears the saved
   router and consent. Select both chats again and collect their
   confirmations with **Receive setup and new texts after renewal**,
   **Read new texts if only one selected chat has them** and **Save this
   router** selected. Both unread reminders should appear before another
   inbox check. Neither message body should appear in the confirmation
   results. Reopen the link and verify both router
   shortcuts. Read the first chat and choose **Select next unread
   chat**. Verify the second stays unread until opened and each chat
   contains one copy of its own text.
5. Have the second contact stop delivery to the phone. Transfer the
   private stop notice to the phone. The first chat must reject it.
   Apply it to the second chat and restart. Both saved histories should
   remain readable and only the first chat should still allow replies.

The GrapheneOS 17 emulator passed the group test with the debug APK
and Linux apps from `2e64dea97ca1` over ADB reverse. After sync the
phone prepared both requests for review. After
a forced stop during approval, the phone found both waiting inboxes
and offered the matching history router. Selecting it required fresh
consent. With the original app closed on a running host, the phone
received the first chat’s text and started the second conversation.
The next check reported no duplicate delivery.

**Receive only** held both queued replies until **Check inbox** delivered
each once. After another restart, **Review 2 confirmations** selected both pending
contacts. Changing the selection cleared the router and consent.
With two unread chats, the phone showed both reminders without opening
either message. **Select next unread chat** left the second reminder in
place until the chat opened. Reopening restored both router shortcuts.
The phone rejected a
valid stop notice for the wrong chat. Device revocation held after
reopening. This run used `--full-day` to renew for 24 hours plus 15
minutes and checked delivery immediately after renewal.

Use `--share-multiple --routed-approval --miss-signals` to exercise both
delivery timeouts. This adds two waits of 61 seconds. First, the driver
copies one recent conversation and a second contact’s name and ID in
one update, leaving a third contact out. It stops the phone before the
second contact accepts setup. After the first minute, the contact reviews
the missed signal and confirms **Retry inbox setup**. On restart, the
phone reviews both inboxes together and checks them before replying.
For the first contact’s renewal,
the driver stops the phone again, queues a text on the contact’s desktop
and restarts that desktop. After the second wait, the contact reviews
and retries the confirmation. Both retries require a fresh passphrase
and consent. The phone uses **Receive only** to collect the new text
while holding its queued reply for a separate send. The original app
stays closed during each recovery.

The GrapheneOS 17 emulator (build `2026122100`) passed
`--share-multiple --routed-approval --miss-signals` over ADB reverse
with the x86-64 debug APK from `479390bb4c59`. The phone imported the
selected chat and the second name without the second chat’s texts.
After missing setup it checked both inboxes together. The next check
reported no repeat delivery. After missing renewal confirmation,
**Receive only** collected the incoming text and held the queued reply.
**Check inbox** delivered it once to the intended contact. Neither
recovery needed a private inbox code. Revocation held after reopening.
The original desktop app was closed during recovery, but its host
stayed on. The run checked the 24-hour renewal immediately.

Add `--full-day` to renew for **24 hours + 15 minutes** from the
phone’s request. With `--routed-approval`, the original desktop and
verified contact each try 24 hours first. Both must reject that mismatch
and keep the pending renewal available after restart. The driver checks
the consent text on all three profiles. It does not wait a day.

The GrapheneOS 17 emulator (build `2026122100`) passed
`--routed-approval --full-day` with `bb84006a538b` over ADB reverse.
After the original missed a request, **Review renewal retry** restored
the original duration and deadline after restart. The phone collected
confirmation after another restart, replied while the original app was
closed and rejected access after revocation.

The same emulator previously passed
`--camera --routed-approval --full-day` with the x86-64 test APK built
from `6fb81a4b1eba` over ADB reverse. First inbox setup and renewal used
the shared route for one contact. A second contact used private codes.
The phone recovered a pending reply after a forced restart, fetched
renewal confirmation, exchanged texts with the original app stopped
and applied revocation. The reopened desktop showed one copy of each
exchange. This run checked the longer duration immediately.

The GrapheneOS 17 emulator passed with `--share-multiple` added to those
flags using the x86-64 test APK from `cd8b91a119b3` (optimization level 1,
16 codegen units, no LTO). Router recall after restart, retry with fresh
consent and removal all passed. One refresh updated both saved chats
from the reopened desktop. Each expected text appeared once in the
correct chat. The second inbox used private codes. This run used ADB
reverse and exercised the longer permission immediately. A physical
phone and a full day offline remain separate checks.

The test uses the installed app for each of these steps.

1. Decode the phone’s rendered QR with an external reader, confirm the
   link and import a selected chat. Enable continuing history updates
   separately. Check that **Sync this conversation** selects the correct
   contact and still asks for a passphrase and consent.
2. Background the app, check that the WebView closes and reopen the link.
   Request 15-minute inboxes for two verified contacts. Stop the original
   desktop app and have both contacts accept. Have the first contact
   send a text. Check the second inbox while it is empty, send the
   first text from the phone and verify that only the second contact
   receives it. Have that contact reply. Switch to Offline, reopen
   the link and confirm that inbox checks are unavailable.
   Use the stopped original profile to approve a third contact through
   the Linux CLI. Exchange offline text codes in both directions with
   that contact. Reject a duplicate and retry the original reply.
   Return to Phone only, restart and check both saved inboxes together.
   Verify that changing the selection clears consent and that the
   summary hides message bodies.
   In the default run, tap **Write a message** on the second result.
   Verify the contact and router. Check that the draft is empty and
   the consent box is unchecked.
   Reply to the second contact and check that only they receive it.
3. Queue a reply to the first contact while that contact is offline.
   Force-stop the test app and verify that it starts in a new process
   with the same link. Unlock it and check that the retry reminder shows
   only the intended contact and deadline. Select it from a different
   chat and check that the previous draft and consent are cleared.
   Bring the contact back online and confirm the retry. Force-stop
   and restart the app again. Check that the reminder stays gone and
   the local conversation has exactly one copy before the original
   desktop reopens. Check for duplicates and messages in the wrong chat.
4. Send texts on the reopened original desktop. Retrieve one with **Sync
   shared history** and another during **Check inbox**.
5. Request a renewal for 24 hours by default or 24 hours + 15 minutes
   with `--full-day`. In the manual flow, background the phone, approve
   on the original desktop, stop it again and discard the contact’s first
   confirmation to exercise retry. Reopen the link and select **Finish
   renewal**. Verify that the correct contact is selected and another
   chat’s draft, router, passphrase and consent are cleared. Complete
   renewal with fresh consent. Exchange another text and reply.
   Reopen the original and check that each exchange appears once. This
   tests the duration choice and immediate use of the renewed inbox.
6. Revoke the link on the original, apply the notice on Android and
   check that the inbox and history stay hidden after reopening.

### Test a direct connection between disposable guests

Use only the [isolated cross-VM test network](../../docs/TESTING.md).
Keep the router on one private IPv4 interface. Restrict its listener to
the Linux fixture and emulator host. Keep IPC and the browser on loopback.
Use a separate build directory or guest for the experimental Linux tools.

1. Build the three Linux binaries above with `--features experimental-remote`.
   Start `target/debug/wbgd --data-dir "$ROUTER_DIR" --relay --listen-addr "$PRIVATE_ADDR"`
   on the test host. Use a new disposable directory and a private IPv4
   address with a fixed port. Leave the router running.
2. Save only the router’s public pin in a private file. Set `PIN_FILE` to
   a new file outside the checkout. Do not copy daemon status into logs.

   ```sh
   umask 077
   target/debug/wbg --data-dir "$ROUTER_DIR" status |
     python3 -c 'import json,sys; print(json.load(sys.stdin)["relay_peer_spec"])' > "$PIN_FILE"
   python3 clients/wobbegong-android/build.py --abi x86_64 --lab-router "$PIN_FILE"
   ```

3. Set `TEST_APK` to the resulting `wobbegong-android-lab-…` APK.
   Run the same test command with `--lab-router "$PIN_FILE"`. The fixture
   checks the pin digest in the APK and refuses existing ADB TCP mappings.
   ADB controls the test driver over a separate local socket. The linked
   app connects directly to the router for message and history traffic.
   To include [background delivery](#check-linked-inboxes-while-the-app-is-closed),
   start the managed router with mailbox copies enabled before testing
   and use its pin for the APK. Use a dedicated x86-64 emulator with unmetered Wi-Fi
   as its only active network. Verify that Wi-Fi rejoins automatically
   after you turn it off and back on. Run the test with both options.

   ```sh
   python3 clients/wobbegong-android/tests/linked_inbox.py \
     --serial "$ANDROID_SERIAL" --sdk "$ANDROID_HOME" --apk "$TEST_APK" \
     --lab-router "$PIN_FILE" --background-inbox
   ```

   For a local emulator, use the `emulator-<port>` serial. For the
   [GrapheneOS lab](#prepare-wi-fi-on-the-grapheneos-emulator), add
   `--host-forwarded-emulator` only after verifying that the lab host
   forwards the emulator’s ADB port independently of Android’s network.
   In the single-chat run, the phone requests the Android prompt when
   the contact confirms **Renewed reply**. It closes without a second
   foreground check. Add `--routed-approval` to check first inbox setup and renewal before
   the scheduled delivery. Add `--share-multiple` to the background
   trial to queue a reply and schedule two inboxes with **Receive only**.
   It checks each saved chat offline, recalls the router for both inboxes
   and removes the unsent reply before reconnecting. It verifies that
   using the saved router clears the passphrase and consent, then
   reconnects both and looks for duplicates or mixed chats.

   Add `--background-second-only` to that two-chat run to check
   both inboxes in the foreground and keep only the second selected
   for background checks. The driver checks that changing the selection
   clears consent and the Android prompt covers one inbox. Both contacts
   send while the app is closed. With Wi-Fi off, only the second chat
   should have its new text. The driver opens the first chat offline to
   check that its earlier messages are still readable. On reconnection,
   both chats should show their own new text once. The original desktop
   then reopens and checks the two conversations separately.

   To test the same account on Android and linked Linux, use
   `--linked-replies --background-inbox` with the lab router instead
   of `--share-multiple`. Leave the original app closed during delivery.
   The phone selects **Review inbox after approval**, checks the
   contact and router, sends a reply, schedules a receive-only check
   and closes. Let Android run the job unaided. The test allows two
   minutes for the alert with preview grants. With `--full-day` it
   allows 16 minutes for the initial delay, scheduling window and check.
   A timeout alone does not establish a delivery failure.
   Linux sends its own reply to the same contact. After the generic alert,
   the driver turns Wi-Fi off. With `--detached-check`, the host opens
   the emulator’s notification shade and taps the generic alert. The
   phone must show an empty linked sign-in form. The driver then chooses
   **Read saved activity** on the first unlock. Without that
   flag it unlocks twice and checks that the reminder remains until
   **Read linked replies** opens the saved page. Only the
   Linux reply should say **You · Another linked device**. Neither reply
   counts as an incoming text. While offline, the driver prepares **Wait for texts** from
   the saved chat. After reconnecting, it confirms the check and the
   contact sends a message nine seconds later. The driver restarts the
   app, checks the same shortcut in search results, looks for duplicates
   and reopens the original. Add `--full-day` to
   include unequal grant durations, device removal and renewal.

   To observe the job without a running test driver, add
   `--detached-check` on an emulator that supports
   `am instrument --no-restart`. The driver exits after the activity
   closes. The host checks that the same process is alive and watches
   only for the app’s notification ID. It reattaches after the alert
   to verify the generic wording, secret visibility and sealed copy
   count before opening the app. If the process dies, the temporary
   permission ends and the test fails. Leave the app closed and do
   not manually run the job while measuring automatic delivery.
   With `--linked-replies`, this also checks **Send and wait** before
   closing the app. The contact answers after nine seconds. The phone
   must show delivery and the answer in the same result. This send
   requests a saved router. The later background check leaves that
   option off so offline review must use the address saved on delivery.

   To test a second automatic delivery to one inbox, add
   `--repeat-check --detached-check --full-day` to the background
   run. Use matching updated clients and a new or renewed day approval.
   The signed request advertises that the phone can retain two receipts.
   Older clients can reject this new request. Existing approvals and
   short previews continue to send one text at a time.
   Leave the original desktop closed and the phone on the same
   unmetered Wi-Fi. After the first alert, the contact sends another
   text. The driver stays detached for the 30-minute minimum interval.
   It allows 15 more minutes for Android to start the next check and
   one minute for completion and observation.
   The emulator must report recent job completions through
   `dumpsys jobscheduler`. Only a match for the app’s job leaves the
   emulator. The driver checks the next scheduled job, opens both
   texts offline in order and checks for duplicates on the phone and
   the reopened desktop. A timeout can also mean Android delayed the
   check or the emulator’s diagnostic format changed.

   For the single-chat renewal scenario, use `--routed-approval` with
   `--camera --background-inbox --detached-check --full-day` on the
   same lab build. After renewal the driver opens the reply form with
   an empty address, opens the camera and feeds the desktop invitation
   image to the installed decoder. It verifies the selected contact,
   router and cleared consent before sending with the scanned value.
   This exercises the camera controls and decoder. Check optical
   capture from the desktop screen separately on a physical phone.

   The driver grants notification permission and accepts **Close and
   check** for the disposable account. It waits for Android to run the
   job, verifies the generic alert, switches Wi-Fi off and opens the
   saved conversation without a network. It switches Wi-Fi back on
   for a live retry and checks for duplicates on both devices. Keep
   ADB independent of Android’s Wi-Fi throughout the test.
4. Stop the test router and discard the lab APK and disposable profiles.

The `android-inbox-lab` feature adds one exact private address, port and
public key for this emulator build. Ordinary debug and signed trial builds
retain the loopback restriction on linked phone inboxes. A lab build is
for disposable tests only. Never distribute it.

### Prepare Wi-Fi on the GrapheneOS emulator

On emulator 37.2.1 with GrapheneOS 17 build `2026122100`, Wi-Fi scans
completed but found no networks. The guest kernel repeatedly logged
`hwsim: genlmsg_parse returned -34`. The following setup restored
`AndroidWifi` for this disposable emulator.

1. Append `-feature -WiFiPacketStream` to the emulator launch command
   for this run. Restart Android, wait for the launcher and let DHCP
   finish. Leave Android’s network validation enabled.
2. Turn off mobile data and Android wireless debugging. Check that
   `adb shell cmd wifi status` shows a connection and Android reports
   unmetered Wi-Fi as the default network. Confirm the pinned test
   router is reachable over Wi-Fi.
3. Use the lab host’s private IPv4 address and port 5555 as the ADB
   serial. Use only a dedicated Ranchu x86-64 userdebug emulator with
   no Android TCP debugging port configured. Keep the host’s ADB
   service restricted to the test network. Verify that ADB still works
   when Wi-Fi is off and that Wi-Fi rejoins automatically.
4. Run the background test above. Restore the original launch command
   and restart Android. Wait for `adb shell getprop sys.boot_completed`
   to return `1` before restoring the original mobile data setting.
   On build `2026122100`, enabling data before the restart left it off
   after boot. If it was originally on, run `adb shell svc data enable`
   and verify the default network is validated again.

## Previous test build results

On GrapheneOS 17 emulator build `2026122100`, APK `8f33b6aa9188` and
matching Linux clients passed the 101-text recovery check. With the
ADB reverse router disconnected, the WebView Enter event opened page
two and left 50 unread texts on page one. Reading them cleared the
remaining reminders. The test did not exercise a physical keyboard.

In the mixed activity check on the same build, two inboxes failed
without their router. The phone selected both for a receive-only
recheck and collected the waiting messages after the mapping returned.
With the original app stopped, the reply-only option opened the second
Linux reply and left the other chat unread across restart. Both the
contact and reopened original showed each expected message once.
Removing Linux paused sharing. The phone renewed without sharing and
the next reply appeared once on both desktops.

On GrapheneOS 17 emulator build `2026122100`, APK `99c9aa174e07`
passed the mixed activity check with matching Linux clients over ADB
reverse. With the original desktop off, the phone opened the chosen
chat, offered **Wait for texts** and kept only the chosen messages and
router when starting a reply. After a forced restart the other chat
still had its reminder. Repeated checks and reopening the original
desktop showed each expected text once. The phone renewed access
after the owner removed the linked Linux device.

In the two-inbox check on the same build, the phone kept both queued
replies until an explicit retry. After the original desktop returned,
the phone synced both chats and restarted. During **Receive only** with
**Wait for changes**, the desktop sent a text nine seconds after the
check started. The phone showed it once and cleared the history options.

The shared history recovery check on the same build resumed both chats
after restart. With only the second chat active, the phone opened the
oldest of 51 new texts on page two. After the driver disconnected the
test router, browsing showed all 50 remaining texts in order. Returning
to the older page showed no unread reminders.

On GrapheneOS 17 emulator build `2026122100`, the standard debug APK
from `9cfc5c7c1614` reported a new text and an unseen linked reply in
one chat without opening it. The phone reopened a blank device sign-in
after restart. With ADB reverse disconnected, **Read saved activity**
left both chats closed until selection. **Read oldest activity** focused the earlier
Linux reply. The second chat stayed unread across restart. Reconnecting
and checking twice showed each text in the first chat once. A separate
check opened the oldest unread text in the second chat alone. Removing
Linux paused sending in that chat. The second chat kept its send
button. After renewal, the original and contact desktops each received
the next Android reply once. All Linux profiles and the router ran
on one Ubuntu host. The test used day approvals without waiting a day.

On GrapheneOS 17 emulator build `2026122100`, lab APK `be9c22a80bab`
and matching Linux clients passed `--repeat-check` with a new day
approval. The first alert appeared 19 seconds after detaching the
driver. The contact sent a second text to the same chat while the
original desktop was closed. Android ran the next check automatically
30 minutes 21 seconds after the alert and scheduled another regular
job. With Wi-Fi off, both texts opened once in order. Reconnecting
the phone and reopening the original desktop added no duplicates.
Revocation held. This used temporary emulator Wi-Fi and a forwarded
test router. Physical phone scheduling still needs verification.

In a separate run on the same APK, a linked Linux device replied
while the original desktop was closed. The phone posted its generic
alert after 19 seconds. With Wi-Fi off, the host tapped the alert in
the emulator’s notification shade. The phone opened a blank linked
sign-in form and **Read saved activity** showed the Linux reply after
one unlock. The phone reconnected and received another text. Restart
and reopening the original desktop preserved one copy of each message.
Removing the linked Linux device paused reply sharing. The remaining
phone renewed its inbox and sent another reply successfully.

On GrapheneOS 17 emulator build `2026122100`, APK `fb8c7401a143`
posted the first alert after 19 seconds. The driver observed another
automatic check 32 minutes 26 seconds later with the app still closed.
Offline reading confirmed the first text once, then failed at
`repeat_offline`. The run did not establish that the second text
arrived once in order, or reach reconnect and revocation. A Linux
reproduction showed that the sender was waiting for the first receipt.
The locked phone can only save sealed copies until the user unlocks it.

On GrapheneOS 17 emulator build `2026122100`, APK `91a62239c376`
posted an alert 19 seconds after the test driver detached. The contact
then sent a second text while the original desktop app remained closed.
Android showed the same app process and a ready job with all constraints
satisfied, a 30-minute minimum and no deadline. The driver timed out
45 minutes after the first alert without observing a second start.
The run ended before offline reading, reconnection or revocation.

On GrapheneOS 17 emulator build `2026122100`, lab APK `ef7b56e638d2`
cleared the signup passphrase when switching to the existing account.
With the original app closed, **Send and wait** saved the pinned router
after a verified reply. The next background check did not request another
save. Android posted an alert 19 seconds after the driver detached.
With Wi-Fi off, **Reopen and read linked replies** opened the Linux
reply on the first unlock and cleared its reminder. The phone reused
the saved address, reconnected and received another text. Restart and
reopening the original showed no duplicates. Removing linked Linux
paused sharing. The phone renewed and sent again.

In a second run on this APK, the driver opened the camera and supplied
desktop QR images to the installed decoder. The reply form accepted the
router invitation after renewal and cleared prior consent. The contact
confirmed the reply over that route. Android posted a generic alert 19
seconds after detachment. Offline reading, reconnecting without duplicates
and reopening after revocation passed. Both runs used matching Linux
clients, a pinned lab router and day-long grants exercised immediately.
ADB controlled the emulator without forwarding messaging traffic. These
runs covered the first scheduled check and did not test optical capture,
repeated scheduling or battery use on a physical phone.

On GrapheneOS 17 emulator build `2026122100`, lab APK `f81fc1dcf598`
received a Linux reply with the original app closed. Android raised
the generic alert 19 seconds after the driver detached. With Wi-Fi off,
the reminder remained after closing and reopening the link. **Read
linked replies** showed the Linux reply once and cleared the reminder.
After reconnecting, a later incoming text, restart, Linux removal,
paused sharing and phone renewal all passed. The test used a pinned
private router and exercised day-long grants immediately.

In a separate single-chat run on the same APK, the phone renewed its
inbox and sent a reply. After verified delivery it offered **Close and
check** without another passphrase or foreground inbox check. Android
ran the job automatically. The driver observed the alert 19 seconds
after detaching. Offline reading, reconnecting without duplicates and
reopening after revocation passed. Each run tested the first scheduled
check. Neither measured repeated checks or battery use on hardware.

GrapheneOS 17 emulator build `2026122100` and matching Linux clients
passed the linked reply trial on lab APK `c9240ca14f73`. With the
original app closed, **Send and wait** showed delivery and an answer
sent nine seconds later. The phone then requested **Close and check**
on the pinned Wi-Fi router. Android started the job automatically.
The driver detached before the alert. Android recorded about 20 seconds
between job start and completion. The host observed the generic alert
19 seconds after detaching. No manual job start was used.

With Wi-Fi off, the phone showed the sealed Linux reply once as
**You · Another linked device**. After reconnecting it received a
second delayed text through **Wait for texts**. Restart, duplicate
checks on both desktops, Linux removal, paused sharing and phone
renewal passed. These checks used day-long permissions immediately.

Earlier builds `2782972c0a22` and `18b71107f22d` missed the regular
job’s 16-minute test window with and without an attached driver. The
new result covers the first expedited check on one emulator. Android
may still defer ordinary checks or decline expedited scheduling.
Use a foreground check for time-sensitive messages.

On the GrapheneOS 17 emulator, debug APK `88a44a2c74d3` and matching
Linux clients transferred two of three verified contacts in one QR
image without their texts. The desktop then shared both chats in four
QR images. The phone kept its camera open until it had all four parts.
Both scans filled the complete encrypted copy and left the passphrase
blank. The test driver supplied images from the desktop canvas. The
same ADB reverse run passed grouped renewal after restart, delivery
stop for one contact and revocation. The desktop app closed during
the exchange while the host stayed on. Check focus and scanning
distance separately with a physical camera.

GrapheneOS 17 emulator build `2026122100` passed the two-contact trial
with `--share-multiple`, `--background-inbox` and `--host-forwarded-emulator`.
It used the x86-64 lab APK from `3f9bc0afc103` and Linux binaries built
with `experimental-remote`. ADB controlled the test over the
host connection. Messages used the pinned private router over Wi-Fi.
The original desktop app was closed and its host stayed on. After
**Receive only**, one scheduled job saved texts for two contacts and
showed a generic alert. With Wi-Fi and cellular off, each chat showed
its own text once. A queued draft was still available for removal.
Neither desktop received it. Reconnection and revocation passed.
The test driver used **Queue for next check** before the earlier restart
so it could distinguish an unsent draft from a reply already submitted
to the router.

The same emulator passed `--background-second-only` with x86-64 lab
APK `e92e9e4957d1` and Ubuntu clients from `87605a8a71ad`. **Receive
only** checked both chats. The Android prompt covered one inbox and
the worker saved one sealed copy. With Wi-Fi and mobile data off, the
second chat had its new text. The first still showed its earlier reply
and received its new text on reconnection. The phone and reopened
desktop each showed both texts once in the right chats. The held draft
stayed local through removal. Revocation passed. ADB controlled the
driver without forwarding message traffic. The desktop app was closed
during delivery and its Ubuntu host remained on for the private router.

On GrapheneOS 17 emulator build `2026122100`, the x86-64 debug APK
from `752310bdddf5` passed `--routed-approval` over ADB reverse. Both
setup deadlines appeared immediately. A two-chat check showed both
shortcuts. Opening one chat and force-stopping the app preserved the
other shortcut. **Read new texts** marked the expected text once.
With the contact offline, the phone queued three replies. After a
restart it edited the first and last and removed the middle one.
The phone, contact and reopened original desktop each showed both
corrected replies once. Neither desktop received a draft or the
removed reply. Renewal, paging and revocation passed. The original
app was closed during offline messaging. Its host remained on.

On GrapheneOS 17 emulator build `2026122100`, the x86-64 debug APK
from `88f9a91bdf8c` used the directory for a routed inbox request, a
new message and queue review after a forced restart. With the original
desktop off, importing the second contact’s older export showed one
earlier text and three newer texts once each, in order. The first
contact’s history stayed separate. The `--routed-approval` run over
ADB reverse also passed reply retry, renewal, paging and revocation.

The `--recover-manual` check passed with the debug APK and Linux
clients from `9cfc5c7c1614` on the GrapheneOS 17 x86-64 emulator
(build `2026122100`). After a forced restart with ADB reverse
disconnected, the phone opened a text from the recent copy and
prepared a request for the same contact. The final import showed
all 11 texts once in order and cleared the reminder.

With APK `fa57ac733263`, the phone reopened three pending replies,
edited the last one and removed the
middle one. The contact and reopened original desktop each showed
the corrected text once. Neither showed the old draft or removed text.

The `--recover-history` check passed on the GrapheneOS 17 emulator
(build `2026122100`) over ADB reverse with the x86-64 APK and Linux
desktop from `9cfc5c7c1614`. Both partially synced chats resumed
together after a restart. The phone cleared the obsolete private
request when the first chat advanced. After another restart and a
delayed contact import, the newer name remained and the two chats
contained 16 and 15 texts respectively, each in order with no duplicates.
The original desktop stayed online for shared history.

With the updated Linux desktop and the existing x86-64 debug APK
`ef96ea64c1cc`, the GrapheneOS 17 emulator (build `2026122100`) synced
a new name for one shared chat over ADB reverse without a new message.
The name stayed with that contact after a forced restart. **Use original**
on the desktop restored the previous name at the next combined inbox
and history check. Existing messages still appeared once.

The x86-64 debug APK from `ef96ea64c1cc` passed the foreground run on
GrapheneOS 17 emulator build `2026122100` over ADB reverse. With the
original app closed and the contact offline, the phone queued three
replies. After a forced restart it removed the middle one. The other
two appeared once on the contact and original desktop, and on the
phone after another restart. The phone also renewed access, synced
50 newer texts, opened the older page and returned to the same 50 in
order. Signed revocation persisted across reopening. This run did
not cover a physical phone, contact renaming or partial history recovery.

The x86-64 test APK from `a812a3782ab1` passed the default foreground
run on GrapheneOS 17 emulator build `2026122100` with matching Linux
clients on disposable Ubuntu. With the original app closed, the phone
chose **Write a message** on the second inbox. Only that contact got
the text. For the first contact, the phone kept saved page one visible
while composing, queued a reply while the contact was offline and
retried after a forced restart. Reopening the desktop showed one copy
of each exchange in the correct chat. Shared history, renewal and
signed revocation passed. The run used ADB reverse. It did not measure
receipt latency or test a rename, a second saved page, background
recovery or a physical phone.

The x86-64 test APK from `087b6b8de31b` passed `--share-multiple` on
the GrapheneOS 17 emulator, build `2026122100`, with matching Linux
clients on disposable Ubuntu. The phone reviewed both waiting histories
with the original closed. After the test removed the ADB router mapping,
the phone kept the checked chat visible and queued a reply. It recovered
the pending reply after a forced restart. A confirmed retry delivered
one copy to the contact and one to the reopened original. The phone
synced both chats separately in one request. Renewal and signed
revocation passed. This foreground run used ADB reverse. It did not
exercise a physical phone or recovery from an unreadable background copy.

The x86-64 lab APK from `82422f5a8c22` passed the two-inbox trial on
GrapheneOS 17 emulator build `2026122100`. The driver combined
`--share-multiple --background-inbox --host-forwarded-emulator` with
`--camera --routed-approval --full-day`. ADB controlled the emulator.
Messages traveled over unmetered Wi-Fi to the pinned Ubuntu router
without ADB TCP forwarding. Mobile data was off.

The phone imported two of three verified contacts without any texts.
The desktop then shared both histories separately from the contact
transfer. With the original app closed, one scheduled job saved two
sealed copies and posted one generic alert. With Wi-Fi off, each chat
shortcut opened its own new text once. The phone recalled the router
for both inboxes and cleared consent. Both reconnected without duplicates.

After the desktop revoked the phone, history sync locked the link before
the driver supplied the notice for local cleanup. The link stayed locked
after reopening. The phone process and Ubuntu host stayed on during
scheduled delivery. The longer grant was exercised immediately.

The x86-64 `android-inbox-lab` APK from `22532520b09f` passed
`--camera --routed-approval --background-inbox --host-forwarded-emulator`
on GrapheneOS 17 build `2026122100` with the temporary Wi-Fi setup above.
The debug APK used optimization level 1, 16 codegen units and no LTO.
Disposable Ubuntu ran matching `experimental-remote` Linux binaries
with the `test-fast` profile and a managed router with mailbox copies
enabled. ADB controlled the driver without TCP forwarding for messages.

After enrollment, the phone retried a missed renewal request and the
owner and contact approved separately after restarting. The request,
approval and confirmation all crossed the pinned router without manual
codes. Four forced app restarts covered pending replies and renewal.
With the desktop app closed, the phone received a queued text and
replied. Android then saved a sealed batch with the activity closed
and posted a generic alert. The phone process stayed alive.

With no active network, reopening cleared the alert and scheduled job
and showed the new text once. Wi-Fi reconnected and the live retry and
desktop catch-up showed no duplicate. Revocation held after reopening.
The Ubuntu host stayed on. The test used the renewed inbox immediately.

The x86-64 `android-inbox-lab` APK from `0ef0b86c72fd` passed
`--camera --routed-request --routed-renewal` on GrapheneOS 17 emulator
build `2026122100`. The debug APK used optimization level 1, 16 codegen
units and no LTO. Ubuntu ran the matching `experimental-remote` binaries
with the `test-fast` profile. ADB controlled the test. The pinned router
received traffic from the emulator host without ADB TCP mappings.

The first request went out with the original desktop app closed.
After a forced app restart, the phone retried with the same deadline.
The desktop rejected a mismatched duration and retained the request
across restart. The owner approved it without entering a request code
and passed the approval privately to the contact. An early check had
timed out safely. The restarted phone fetched confirmation and exchanged
texts with the original app closed. The desktop caught up exactly once
and revocation held after reopening. The test used the renewed inbox
immediately and kept the Ubuntu host running.

Two x86-64 debug builds from `1496d95bf3af` passed
`--camera --routed-renewal` on GrapheneOS 17 emulator build `2026122100`.
The standard APK used ADB reverse. The `android-inbox-lab` APK used a
pinned private router on disposable Ubuntu with `experimental-remote`
Linux binaries from the same commit. ADB controlled the driver. During
renewal the router counted traffic from the emulator host with no ADB
TCP mappings. Both APKs used optimization level 1, 16 codegen units and
no LTO.

An early check timed out and kept the renewal pending. The phone app
stayed stopped while the desktop approved and exited, then the contact
accepted and queued a text. A new process fetched the confirmation with
fresh consent, received the queued text once and delivered a reply. The
reopened desktop showed both once. Revocation held after reopening.
The standard APK also passed the lost-code recovery test with **Finish
renewal**. The tests used the renewed 24-hour inbox immediately. The
Ubuntu host stayed on throughout.

The standard x86-64 debug APK from `cf5caca101fb` passed the two-contact
test on GrapheneOS build `2026122100` (Android 17, API 37). The test
force-stopped the app with an unconfirmed reply while the contact and
original desktop app were closed. A new process reopened the same link.
The reminder showed the correct contact and deadline without the text.
Selecting it cleared another chat’s draft and consent. After the contact
returned, the phone retried with fresh consent. A second process restart
showed no reminder and one saved reply before the original app reopened.
The contact and reopened desktop also showed the reply once.

This run used optimization level 1, 16 codegen units and no LTO. ADB
reverse connected the emulator to a pinned router on disposable Ubuntu.
The router host stayed on. The test also covered first send, shared
history, renewal, revocation and camera preview with desktop QR images
supplied to the decoder.

The standard x86-64 debug APK from `ddef5b6e7f81` passed the two-contact
test on GrapheneOS build `2026122100` (Android 17, API 37). It used
optimization level 1, 16 codegen units and no LTO. ADB reverse connected
the emulator to the pinned router on disposable Ubuntu. With the original
app closed, the phone started an empty chat. Only the selected contact
received the text. Reopening the desktop showed each exchange once in
the correct conversation.

During renewal the test closed the WebView and engine, kept the Android
process alive and discarded the first confirmation. After reopening,
**Finish renewal** cleared another chat’s draft and credentials. The
phone completed renewal with a replacement confirmation and fresh
consent, exchanged texts and later applied revocation. The workflow
passed with pasted codes and with the camera preview and desktop QR
images supplied to the decoder. The Ubuntu host stayed on throughout.

The x86-64 lab APK and Linux clients from `6047cf1d201c` passed the
background inbox test on a stock Android 15 emulator. The emulator,
managed router and clients shared an isolated network on disposable
Ubuntu. The network had no internet route. Captive portal checks were
disabled on this emulator so Wi-Fi would reconnect. The debug-signed
APK used optimization level 1, 16 codegen units and no LTO.

With the original desktop app closed, Android scheduled the job and
posted a generic alert after saving a sealed batch. Opening the phone
offline cleared the alert and canceled further checks. Unlocking the
link and opening the saved chat showed the new text once. The online
retry and desktop restart also showed it once. Revocation still held
after reopening. ADB drove the test without forwarding message traffic.
The phone process stayed alive. A physical phone and a full day with the
original computer off remain unverified.

The regular x86-64 debug APK from `0700cae5bbd5` passed the two-contact
test on the Android 17 GrapheneOS emulator using ADB reverse. The phone
reopened both inboxes, checked them together and replied to each contact
separately while the original app was closed. Reopening the desktop
showed each exchange once in the correct chat. The test also passed
history sync, renewal and revocation after restart.

The lab APK from `eed41be5261d` with `android-inbox-lab` repeated
that test on GrapheneOS build `2026122100` against Ubuntu binaries
from `0700cae5bbd5` with `experimental-remote`. It rejected the wrong
key at the approved address. The router host counted packets from the
emulator host with no ADB TCP mapping. ADB still controlled the driver.
The original desktop process stopped, while Ubuntu continued to run
the router and both contacts. Physical hardware, background delivery
and a full day with the original computer off remain unverified.

The x86-64 debug APK from `2996905562fa` passed the linked inbox test on
GrapheneOS build `2026122100` (Android 17, API 37, Vanadium WebView).
The Linux accounts and pinned router ran on disposable Ubuntu. ADB
reverse dropped one-way writes when the phone closed the socket immediately
or shut down its write side. On this loopback path, the app now waits
for a verified router response on the same connection for both inbox
and shared history requests. Only the contact’s signed receipt confirms
a reply. Only an authenticated history page advances sync. The test used separate
profiles and stopped the original app. It did not power off the router
or test a physical handset.

The universal test APK from `dc6a1cf` passed debug-signature verification,
16 KiB ZIP alignment, and checks of the embedded UI and both native engines.
Its APK and CycloneDX inventory checksums matched the generated manifest.
The installed APK on an Android 15 x86-64 emulator with KVM matched the
manifest checksum. The app created a local account through the Android UI.
After backgrounding, the UI showed **Vault files found** and required the
passphrase to reopen the same account. ADB timed out in that earlier test.
The GrapheneOS emulator accepted ADB from the disposable Linux peer
during the linked inbox test.

## Install on a disposable test device

With the intended test device connected to ADB, install the APK at the path
printed by the build, then start **Wobbegong Test**:

```sh
adb install -r /path/to/wobbegong-android-test.apk
adb shell am start -n org.wobbegong.android.test/.MainActivity
```

Use a test account and test content. Returning to the app after it has been
backgrounded should show **Vault files found** and require the passphrase
again. At phone widths, the locked screen uses the full width and identifies
the selected account action to Android accessibility services. After unlocking,
choose a contact from **Chats** to open the conversation. Tap **Chats** again
to go back to the list. Its count shows new messages in conversations you
aren't viewing. App uninstall removes its private data. A disposable VM reset
also removes the installed APK and its vault.

Android **Back** closes an open dialog, returns from conversation details
to the conversation, or returns from a conversation to **Chats**. From the
top-level screen, **Back** leaves the app and locks the vault.
[Android Back navigation](https://developer.android.com/guide/navigation/custom-back/predictive-back-gesture)

The Android 13 x86-64 VM check exercised install, local account creation,
engine exit on backgrounding, locked restart, and unlock with the same
passphrase. The universal APK from `13e54d8a5584` also passed on an Android 15
x86-64 emulator. The foreground WebView showed account creation and vault
discovery. The test drove account and chat requests through loopback IPC and
verified an invitation, encrypted DMs in both directions with read receipts,
and return to the same locked vault with message history intact. ARM64 was
build-verified. Physical device testing remains open.

For that emulator check, a test-only proxy passed traffic from the emulator's
loopback to a Linux loopback relay through the emulator's virtual network.
The ADB reverse path in this environment dropped a one-way send when its
socket closed immediately. A plain TCP probe reproduced the loss before the
successful chat check. [Android emulator networking](https://developer.android.com/studio/run/emulator-networking-address)

The app uses Android's secure-window flag, so the app area can appear blank
in VNC and other screen captures.
[Android secure windows](https://developer.android.com/reference/android/view/WindowManager.LayoutParams#FLAG_SECURE)

To attach files or preview a Discord export, open the file picker in
Wobbegong and choose the files in Android. Opening the system picker locks
Wobbegong and discards unsent drafts across all chats, even if you cancel
in Android. Development builds warn before leaving if you have unfinished
messages, edits, thread replies or staged attachments. Choose **Keep editing**
to stay in chat. When composing a message, pick files first and type your
message after you return.

Unlock when you return, reopen the same file picker, and choose
**Use files**. **Choose other files** replaces the selection and **Discard**
clears it. The selection is held in memory until used or until you leave the
app again. The normal draft or archive preview opens after confirmation.

The x86-64 test APK built from `52ef99a` passed the document-picker flow on an
Android 15 emulator. Returning from DocumentsUI reopened the same vault locked.
After unlock, the app previewed a 52-message export, saved it after retention
consent, and opened both pages of the saved archive search.

To [save an original image](../../docs/MEDIA.md#download-an-original-image)
or [video](../../docs/MEDIA.md#download-an-original-video),
tap **Download original** and choose a file location. Unlock again, return
to the same attachment and tap **Download original** again. Confirm
**Save image** or **Save video**. GIF, JPEG, PNG and WebP images up to
64 MiB retain their original bytes, including GIF animation. Keep the
app open. The file is unencrypted and the provider may sync it. Cancelling
can leave an empty or partial file. Local JVM and Linux-hosted Android
engine checks cover the stream and file handling. The system picker still
needs a physical phone check for both images and videos.

To [save your own Space posts](../../docs/PRIVACY.md#save-your-own-space-posts),
open **Space rules**, acknowledge the warning and tap **Save my posts in
Android**. Choose a file. Unlock again, repeat the same steps in that
Space, then confirm **Save my posts**. Keep the app open until it finishes.
The JSON contains readable text and dates for posts written in this vault.
Your provider may sync the file. Cancelling can leave an empty or incomplete
file. The system picker still needs a physical phone check for this export.

To export a saved Discord archive, open it and choose **Export saved
channel → Save channel JSON in Android**. Choose a destination in Android.
After returning to Wobbegong, unlock the vault, reopen the same saved
channel, choose export again, and then choose **Save JSON**. The file has
the full saved channel and its retained versions as readable JSON outside
the vault. Android can leave an empty file when an export is discarded.
An interrupted write can leave an incomplete file with some providers.

The [test package workflow](../../.github/workflows/test-packages.yml) builds
this APK when package inputs change on `testing`. It uses the same packager
as the [rebuild command](../../DEVELOPMENT.md#rebuild-test-packages).
[Platform support](../../docs/PLATFORM_SUPPORT.md)
