# Wobbegong Android trial and test builds

This internal build uses the same Rust engine, SQLCipher vault, and local
client as Wobbegong Secure. It requires Android 8.0 or newer and bundles
native code for ARM64 and x86-64. The app keeps the vault in its private
storage and locks when it leaves the foreground. Its WebView and IPC stay on
loopback. Device recovery, public router discovery, external link previews
and production distribution are outside this build.

## Try an existing account on an Android phone

Use the same app on stock Android and GrapheneOS. Keep the original
vault on the device where you created it. Each linked phone has its
own keys and passphrase. Use disposable accounts for this trial.

1. [Install Wobbegong Test](#install-on-a-disposable-test-device) on the
   phone. For live messages, [forward the router port with ADB](#check-a-linked-inbox-with-the-desktop-off).
   For direct Wi-Fi on an ARM64 phone, start
   with [Wobbegong Lab](#use-a-private-router-on-an-arm64-test-phone).
   These apps have separate vaults.
2. Tap **Link device**. If you see [**Set up QR scanning**](#prepare-the-camera-before-sign-in),
   you can allow camera access now. Choose a phone passphrase, repeat
   it and tap **Create device request**. **New account** creates a
   separate identity.
3. Approve the request on your [original Android phone](#use-one-account-on-two-android-phones)
   or [Linux computer](#link-an-android-phone-to-a-linux-account).
   Compare the device ID, then scan the approval and the account ID
   separately on the new phone. Check the account ID before confirming.
   If the original phone locks, [show the approval again](#approve-a-new-device-from-an-android-phone)
   within 15 minutes of creating the request. If the new phone locks,
   choose **Saved link** and enter its separate passphrase.
4. Choose what to share. An empty chat list is normal after linking.
   Use **Set up new messages only** to keep old texts on the original.
   For [several contacts on one router](#set-up-several-new-contact-ids-together),
   tap **Choose chats together** on the original phone. On the linked
   phone, scan the QR code or [enter the displayed list of IDs](#enter-several-contact-ids-without-a-camera).
   If setup is interrupted, [choose pending inboxes](#recover-selected-inbox-requests-after-a-restart)
   or [scan the code again](#resume-inbox-setup-from-a-scan).
   To bring earlier messages over, share selected chats from
   [Android](#share-chats-from-android) or [Linux](#update-shared-history).
   For live messages, the original device and each contact must approve
   the new inbox.
5. Keep the linked phone open while contacts approve. Choose **Receive
   only** to collect setup for each inbox within the first minute.
   If a chat still shows **Waiting for setup** after that, ask that
   contact to [retry inbox setup](../wobbegong-secure/README.md#retry-missed-inbox-setup)
   and check again before the displayed deadline. If the 15-minute
   approval window closes, [review the waiting chats](#recover-selected-inbox-requests-after-a-restart)
   before requesting fresh approvals.
6. On the linked phone, open **Find a saved conversation**. If you skipped
   copying contacts, compare the full ID and [give the inbox a private
   name](#name-a-chat-on-the-linked-phone). You can do this before the
   first message. If you have several IDs to check, the original device
   can [show a fresh search QR](#find-approved-chats-again).

Once the inbox is active, you can close the original app. Keep the router
running for live messages. Syncing shared history still requires the
original device online and unlocked.

| On the linked phone | What happens |
| --- | --- |
| **Reopen saved link** | List contacts without showing messages. Renew an expired request if linking is still pending. |
| **Read saved activity** | Read texts and linked replies already on the phone, even offline. |
| [**Write a message**](#write-from-sign-in) | Find a ready inbox by name or ID and open a blank message without reading the conversation. |
| [**Review inboxes for new texts**](#review-inboxes-at-sign-in) | Check the chats and router first. Confirm **Receive only** to collect new texts and return receipts while keeping drafts queued. |
| [**Review shared history**](#update-shared-history) | Catch up on chats already shared by the original device, even without a live inbox. |
| [**Review affected inboxes**](#resume-sharing-after-adding-or-removing-another-device) | After a device list update, see which chats can still receive but need renewed approval to send. |
| [**Review queued replies**](#write-a-reply-while-disconnected) | Inspect or edit drafts offline. Sending requires a separate confirmation. |
| [**Check for receipt · Receive only**](#check-a-single-reply) | Check whether a submitted reply arrived. Leave the next draft queued. |
| **Check inbox** | Send or retry pending replies as well as receive texts. A reply awaiting a receipt may already have arrived. |

For new messages, the contact must have approved this phone’s inbox.
Live delivery also needs the test router. To update shared history from
the original device, bring that device back online and unlock it.

### Start the first chat after closing the app

If you confirmed the link and closed the app before adding contacts,
reopen **Saved link**. On Android Test `2f30541d7c9b`, unlock the link
and choose **Set up new messages only** or **Set up shared history**.
Android Test `2cfe5f11883b` and later also offer these paths at sign-in.

- **Review inboxes for new texts** opens a blank request. Scan or
  enter the [verified contact ID](#scan-a-contact-id-for-new-messages).
  Earlier texts stay on the original device.
- **Review shared history** opens the request options if no chats are
  shared yet. Enter this phone’s passphrase again. Pressing Enter moves
  to the options. Choose **Request full text history** for one chat or
  **Request several shared chats** for two to four. Select the chats
  on the original device.

If **Continue pending update** appears, finish that transfer first.
Use **Reopen pending request** to display its code again. Creating a
new request invalidates an encrypted copy prepared for the previous one.

### More ways to use the same account

| What you want to do | Where to start |
| --- | --- |
| Write while the router is unavailable | [Save a draft on the linked phone](#write-a-reply-while-disconnected). |
| Exchange texts with a nearby contact without a router or ADB | [Scan offline codes](#exchange-offline-texts-on-a-linked-phone) after approval. |
| Add a computer to your Android account | [Approve the linked device on your phone](#approve-a-linked-inbox-from-an-android-phone). |
| Add a second Android phone without copying old messages | [Pair two test phones](#use-one-account-on-two-android-phones). |
| Get new messages from another contact on a linked phone | [Add another chat](#add-another-chat-to-a-linked-phone). |
| Find saved chats and new IDs in the same QR | [Search several IDs on the linked phone](#search-several-ids-on-the-linked-phone). |
| Find approved chats after discarding the setup QR | [Make a new search QR on the original device](#find-approved-chats-again). |
| Get new texts for selected chats while keeping drafts queued | [Check inboxes from search](#check-inboxes-from-search). |
| Set up several chats without copying contacts or history | [Scan or enter up to four IDs](#set-up-several-new-contact-ids-together). |
| Add shared chats and a new contact from one QR | [Use one scan for shared and private chats](#use-one-scan-for-shared-and-private-chats). |
| Recognize a chat that shows only an account ID | [Give it a private name](#name-a-chat-on-the-linked-phone). |
| Catch up on several chats offline | [Find unread chats](#find-unread-chats). |
| Keep earlier and future texts in sync with that computer | [Share up to four verified chats from Android](#share-chats-from-android). |
| Send new texts to a contact’s other device | [Accept their inbox](#accept-a-contacts-linked-device-on-android) in **Router only** mode. |
| Accept a nearby device when the router missed the approval | [Scan the device ID and approval separately](#scan-an-inbox-approval). |
| Extend access or resend a missed confirmation | [Renew or retry on Android](#renew-or-retry-delivery-as-the-android-contact). |
| Finish renewal in person when the confirmation did not arrive | [Scan the contact’s confirmation](#scan-a-renewal-confirmation). |
| Close a stopped inbox offline and keep its saved texts | [Scan a stop notice](#scan-a-stop-notice) from the contact. |
| Renew several chats from a linked phone without sharing history | [Choose inboxes from search](#renew-inboxes-from-search) and [show the private codes to the original phone](#scan-a-private-renewal-request). |
| Find the right phone among several linked devices | [Search or scan its ID](#find-a-device-on-the-original-phone). |
| Check or remove a device on your own account | [Review or revoke access](#review-or-revoke-access-on-the-original-android-phone). |

### Link an Android phone to a Linux account

For a disposable ARM64 phone, choose the test APK ending in
`-arm64-v8a.apk` or `-universal.apk`.
The `-x86_64.apk` build is for a matching emulator or device.
Check the filename and SHA-256 together before installing this internal
test build. A matching digest identifies the file. Verify its signer
against a trusted test build separately.

| Android Test APK | SHA-256 |
| --- | --- |
| `wobbegong-android-test-4b79c17a39e1-universal.apk` | `c57c6063a675cb8f0533a7f0cf9c5db16451e5f1350da7a23d207d58a3192320` |
| `wobbegong-android-test-c73a04a08c10-universal.apk` | `285ce3b5fc342c629034ee10e635b24ec2b296d297e86a8346053191c4697d77` |
| `wobbegong-android-test-8403063d7633-universal.apk` | `b2fce79ca6357007335048153beaceaa66b5db3a0d04c69cab3c5475a224cf4c` |
| `wobbegong-android-test-f7a69dd20e65-universal.apk` | `5ddf5ff5cd66c38100a05dbadec4c7227a061074c35e4f3cb1e8ba9b086c7595` |
| `wobbegong-android-test-bfee26c54d94-universal.apk` | `f4628121b4bb9838638869ac31a19dc8b674ee8f39294b86573d17487d6f825b` |
| `wobbegong-android-test-00c090fd1b8c-universal.apk` | `5de26363872c49b6102727bae48ce1f5e1b19390f39b15f760fdc6c02071b404` |
| `wobbegong-android-test-658ed5d0da57-universal.apk` | `712de7cb37813e3d3a964f79e21c367601832a5d01ed3aa3410b1408c6d22268` |
| `wobbegong-android-test-7dbd6bf57fde-universal.apk` | `beb9240ad0828b15d6004eb2a58ec264ff6e8957cacbef0fdf19cc8b78f8e903` |
| `wobbegong-android-test-12e311486bd3-universal.apk` | `41604d573cf96c5b4bd36240b2485fc783ad0017dd9bb3d6e181ba3b1473f6d5` |
| `wobbegong-android-test-6f81e8d73696-universal.apk` | `5ace0c7a4f195a20473224e9861e69ccdcc73ff121cf0d782e8dd1c350a491cd` |
| `wobbegong-android-test-b89b5fbe7c51-universal.apk` | `35f839cd5409923961cf3e9657c7202271fd70443a29885d7a1a3953cb598446` |
| `wobbegong-android-test-d55732540a10-universal.apk` | `90de3b053f61671699acc8a6db5e236b6e388a9fadc49da5033f0e642161ff01` |
| `wobbegong-android-test-b5b0aa81d416-universal.apk` | `adb2020177ec198f2faad57ec9dd47e938fc70bde3be7308ecd7d5c7c4935b98` |
| `wobbegong-android-test-b5b3991be409-universal.apk` | `ed4d8a5137b8f6bf08299e8895e84514e54c102361f0abfb5a71a217d0522455` |
| `wobbegong-android-test-f6062b771c66-universal.apk` | `a3eff695c3ce469705be9c770422bcf303047c87b308fc740ad71ae6c4a19cbd` |
| `wobbegong-android-test-7038ead7b4ae-universal.apk` | `ac41acac2ce6417eec9c641478bd6aa337ade6c83e2f1f160fab0e56248dada8` |
| `wobbegong-android-test-318d98490ccd-universal.apk` | `3d528b409640bd8d26c6be8b19a101617da2cd3932ddcc93ac1ee7103928f51e` |
| `wobbegong-android-test-8f8de9042d38-universal.apk` | `e858c145327a382b3df41a510821f4a7870340121b6a1e3a3d78792975a986a2` |
| `wobbegong-android-test-464285be7c71-universal.apk` | `ffe58c45e36be222a56b7a4007f69ab930a9a8a6c9d5c479eb860be930a0f6dc` |
| `wobbegong-android-test-d412391998a3-universal.apk` | `e349c42f9fa09ffc95803ecd41894608f4ace24f9a8f0bc039319bf7267fa291` |

You can [start the first chat](#start-the-first-chat-after-closing-the-app)
after a restart, [resume first inbox setup](#review-inboxes-at-sign-in)
and [check renewal confirmations](#check-a-renewal-at-sign-in). When
more than one option is available, choose by contact ID before connecting.
You can also
[review shared history at sign-in](#update-shared-history) and
[renew paused inboxes together](#resume-sharing-after-adding-or-removing-another-device)
after a device change. The phone shows which chats have pending replies
before a group check. For more than four compatible chats, you can
search by name or ID and choose which chats to sync first. You can
[check a single receipt](#check-a-single-reply)
from a saved chat,
[scan an inbox approval](#scan-an-inbox-approval) for setup or renewal,
[scan up to four contact IDs together](#set-up-several-new-contact-ids-together)
and [renew several inboxes privately](#scan-a-private-renewal-request).
The original device and each contact still approve each chat separately.
Both phones support **Set up new messages only**. The original
phone can show the contact and router codes in the same review. The
second phone scans them separately and can [wait for setup](#wait-for-inbox-setup)
after restarting. The contact can [retry a missed signal](#renew-or-retry-delivery-as-the-android-contact)
beside the affected device. Android Test `4b79c17a39e1`, `c73a04a08c10`,
`8403063d7633`, `f7a69dd20e65`,
`bfee26c54d94`, `00c090fd1b8c`,
`658ed5d0da57`, `7dbd6bf57fde`,
`12e311486bd3`, `6f81e8d73696`, `b89b5fbe7c51`,
`d55732540a10` and `b5b0aa81d416` share a test signer. Physical camera capture and delivery
still need testing.

Use a test account and non-sensitive messages. For live delivery on a
linked phone, the standard test build requires **Phone only** mode and
an [ADB reverse connection to a test router](#check-a-linked-inbox-with-the-desktop-off).
For a single-computer test, run the router, original app and verified
contact in separate profiles. Close only the original app. Keep the
computer, router, ADB connection and contact’s app running.
For a direct connection on an isolated network, use the
[ARM64 lab build](#use-a-private-router-on-an-arm64-test-phone) instead.
It installs as **Wobbegong Lab** with a separate vault.

1. [Install Wobbegong Test](#install-on-a-disposable-test-device) in a fresh
   Android test profile. Stock Android needs no OS changes. Keep your
   original desktop vault on the desktop.
   If the installer reports a signing conflict, keep the existing app and
   its data intact. Use a separate test device or a matching build.
2. On the phone, tap **Link device**. Choose a separate phone passphrase,
   tap **Next**, repeat it and tap **Create device request**. Leave this
   screen open. On earlier builds, start with **Use an existing account
   on this device**.
3. On the original desktop, open **Account and Vault → Approve a device
   or revoke a link**. Enter the request. On the phone, tap **Show
   device ID separately**. Enter and compare [all eight groups of the
   ID](../wobbegong-secure/README.md#link-a-second-device-in-the-app-preview).
   Enter the original vault passphrase and choose **Approve my device**.
4. On the phone, [scan the approval and account ID separately](#scan-a-desktop-approval-or-revocation).
   Compare the full account ID on both screens. Enter the phone passphrase
   and tap **Confirm account link**. At this point the phone can have
   an empty chat list. You can [share selected history](#update-shared-history)
   if you want earlier messages.
5. For new texts, [set up an inbox](#check-a-linked-inbox-with-the-desktop-off)
   for each contact. On an empty link, tap **Set up new messages only**
   to leave earlier texts on the original device. You can also open
   **Linked inbox → Request a linked inbox**. Enter the verified contact’s
   full account ID or [scan it from your original device](#scan-a-contact-id-for-new-messages).
   Check the router and duration, then confirm. Give the private
   request to your original desktop. Below the router code, choose
   **Use this router for approval**. For manual router entry, choose
   **Use private inbox request**. Match the router, duration and IDs.
   Approve and give the resulting code privately to the contact.
   Alternatively, use **Approve and send to contact** on a saved,
   connected router and ask the contact to choose **Review received
   requests**. The contact must verify the device and accept. On the
   linked phone, [wait for setup](#wait-for-inbox-setup) as the contact
   accepts, or check the inbox within one minute of acceptance.
6. Once the phone says you can reply, close the original app. Have
   the contact send a test message. On the phone choose **Receive only**
   or [review inboxes at sign-in](#review-inboxes-at-sign-in). Verify
   the router and contact, enter the phone passphrase and confirm.
   Open the saved text if you chose a summary. Reply using **Send from
   this device**. Confirm the contact received the reply before reopening
   the original app. Check that each message appears once in the intended chat.

### Scan a contact ID for new messages

Use Android Test `6b2f407bc577` or a compatible newer build.
It saves typing one public contact ID. Anyone who sees the QR code can
read that ID. Show it privately, on the original device you unlocked.
The code contains no names, earlier texts, router address or approval.

1. Confirm the link on the new phone first. On the original device,
   choose **Set up new messages only** below the approval or under
   **Manage device…**. This clears the approval QR. Choose a verified
   chat, check the full device ID, enter the original vault passphrase
   and confirm **Review this device for new messages**. Choose **Show
   contact ID for a linked phone**. This option requires an active
   device with no current approval for this chat. On earlier builds,
   including Android Test `a6b8ff1a8c2f`, open the verified chat and
   use **Inspector → Security → Linked devices · Preview → My devices**
   to review all devices instead.
2. On the linked Android phone, choose **Set up new messages only**
   or **Linked inbox → Request a linked inbox**. Leave both the contact
   and router fields empty. Tap **Scan contact ID** or **Scan one or
   more contact IDs**, depending on your build. If Android asks
   for camera access, return to the form and tap again.
3. Compare the full ID below the field with the original device.
   Clear it if it differs. For a saved, connected test router, choose
   **Show router QR code** in the same review on the original device.
   On an original Android phone this requires **Router only**.
   Tap **Scan router QR code** on the linked phone. Compare the address
   and public key. A loopback address still requires the ADB tunnel.
   If no code is available, enter the trusted router separately.
4. On the linked phone, review the duration and create the
   [private inbox request](#check-a-linked-inbox-with-the-desktop-off).
   On the original device, choose **Use this router for approval** to
   fill in the router and both IDs, or **Use private inbox request**
   to fill in only the IDs. Check the router, duration and reply sharing,
   scan or paste the request and confirm with fresh consent. The contact
   must still accept.

### Write from sign-in

1. On the linked phone, open **Saved link**. Enter this phone’s
   passphrase and tap **Write a message**. You can choose a contact
   and write while the original app is closed.
2. Search by contact name or account ID. Compare the full ID even
   when only one result appears. Check when access ends and tap
   **Write a message** beside the intended contact. This opens a blank
   composer. The phone leaves unread texts and queued replies alone.
3. Enter your message. If the address is blank, enter the approved
   router or tap **Scan router QR code**. Check the address, key and
   recipient. To send, reenter the phone passphrase, confirm and tap
   **Send from this device**. To [save a draft offline](#write-a-reply-while-disconnected),
   choose **Queue for next check** instead. You can leave the address blank.

In Android Test `cea2bf3d0c7e`, a new link with
no contacts or inboxes opens a blank setup form. Compare the full ID
with the verified chat on your original device. Both that device and
the contact must approve before you can write.

If a contact is missing from the ready list, search by name or ID.
Open **Before you can write** to review queued replies, check setup
or renew access. If no chats are ready, this section opens for you.
For a new contact, enter the full verified account ID and tap
**Set up this ID for new messages**. Opening setup sends nothing.
In the earlier APK, clear **Ready to message only** to review all chats.

### Write a reply while disconnected

Once a contact has approved your inbox and the phone says you can
reply, you can prepare a draft without a connection to the test router.
Use **Phone only** mode. The original app can stay closed.

1. Find the contact and choose **Write a message**. Enter the text,
   check the contact and select **Queue for next check**. Leave the
   router blank. Enter your phone passphrase and confirm **Queue reply**.
2. After a restart, enter your phone passphrase and tap **Review queued
   replies**. A single chat opens immediately. If several chats have
   drafts, check the contact and deadline under **Pending replies**.
   In Android Test `7dbd6bf57fde`, narrow the list by name or account ID.
   A full ID must match exactly. Clear the search to see send, retry
   and receipt options again. Tap **View queued replies** for one chat.
   Leave the address blank,
   enter the phone passphrase again and confirm the local review.
   You can edit or remove an unsent draft or choose **Queue another
   reply**. Confirm each change.
3. When you reconnect, choose **Receive only** to collect new texts
   without sending drafts. In the universal APK `8f8de9042d38`, use
   **Review inboxes for new texts** at sign-in. Newer builds also offer
   **Check for new texts · Receive only** in the queue review when all
   replies in this chat are unsent. With no saved router in Android Test,
   open **Enter router for these replies** and scan or enter its address
   and key first. Check the contact ID and router, then confirm with
   your phone passphrase. The default summary leaves new texts unread.
4. To send, tap **View queued replies** again. Review the queue with
   the approved router, choose **Review send** and confirm **Send
   reviewed replies**. This sends only the replies in the preview.
   A normal **Check inbox** can send drafts in every selected chat.

In Android Test `9b69f934c1d2`, **Check inbox** lists
the selected chats with pending replies above the passphrase field.
Check the full IDs, draft counts and any reply awaiting a receipt.
That reply may already have arrived. Choose **View queued replies**
beside one ID to review that chat privately, or **Switch to Receive
only** to keep all selected chats and leave their drafts queued. Both
choices clear the previous passphrase and consent. Check the router
again before connecting.

Drafts expire when inbox access ends. If the sign-in screen has no
**Review queued replies** button, reopen **Saved link** and tap **View
queued replies** beside the contact. Builds before `e3348d1b5982`
require the approved address even for local review.

In Android Test `4f29cac888a4`, if this inbox has a saved router,
tap **Review send with saved router** after step 2. This opens a
preview without connecting. Check the contact, router and replies,
then enter your phone passphrase and confirm **Send reviewed replies**.
If the first reply is awaiting a receipt, **Review retry with saved
router** warns that it may already have arrived. **Keep queued**
cancels the preview and clears the address.

In Android Test `21c48a5416ac`, if no router is saved,
open **Enter router for these replies** below the queue. Tap **Scan
router QR code** with the address blank or paste the full
`127.0.0.1:port#key` from your test router. Compare the address and key
with the original device. Scanning leaves the queue offline.

- For an unsent draft, choose **Review send**. Check the contact ID
  and replies before confirming with a fresh passphrase. **Keep
  queued** clears the address.
- If you see **Review retry**, the first reply might already have
  arrived. Tap **Check for receipt · Receive only** under the address
  to use it for a [receipt check](#check-a-single-reply). Confirm the
  check separately. This leaves later drafts queued.

In Android Lab builds from this source, you can also leave the address
unsaved. After **Review queued replies**, tap **Review send with lab
router** if the vault matched this inbox to the built-in router.
Review the contact, router and text before confirming with a fresh
passphrase. **Keep queued** clears the preview without connecting.
If a reply may already have arrived, use **Check for receipt · Receive
only with lab router** to check for delivery without sending it again.
**Review retry with lab router** opens a separate retry preview.
Saved inbox and matching history addresses take priority.

#### Check receipts in several chats

In Android Test `0df089f6442e` and matching Linux builds, a linked device can
check for late receipts without retrying replies. The original device
can stay off. Keep the test router and the contacts’ apps online.

1. Open **Linked inbox → Pending replies**. When several chats have
   pending replies, **Review queued replies** at sign-in also takes you
   to this list.
2. Compare the full IDs and choose **Review receipt check** for a
   group of up to four chats. Only chats awaiting a receipt appear.
   The app separates different router keys and conflicting saved
   addresses. Finish pending renewals separately.
3. Check the selected chats and router. If the address is blank,
   choose a matching router or enter the verified address and key.
   Enter this device’s passphrase and confirm **Receive only**.

This also collects new texts. It leaves later drafts queued and
removes confirmed replies from the pending list. A missing receipt
doesn’t mean the reply failed. **Check inbox** can retry it.

#### Check a single reply

In Android Test `0df089f6442e`, open **Find a saved conversation** or
the saved chat itself. If a reply is awaiting a receipt, tap **Check
for receipt · Receive only**. Check the full contact ID and router.
Only that chat is selected, even if several chats share a router.
Enter the phone’s passphrase and confirm **Receive only**.

The summary keeps new texts unread. A confirmed reply leaves the
queue and any drafts behind it stay on the phone. If the queue changed
while you were reading, reopen **Pending replies** for the latest
status. A chat with only unsent drafts has no receipt to check.

In Android Test `a51459649a1d`, when you saved only the shared history
address, look for **Review send with matching history router**. It
appears only if this chat’s history router key matches the active
inbox. The same choice is available for a retry, receipt check or
renewal when eligible. Check the displayed address and key before
confirming. This leaves history sync off. If you read the queue again,
the app checks the saved address and access deadline again. On earlier
builds, choose **Use matching history router** before reviewing the queue.

In Android Test `b6b18cbe79cc`, if the first reply says **Awaiting
receipt**, try **Check for receipt · Receive only** before retrying.
Check the router or enter its approved address if blank. Enter the
phone passphrase and confirm **Receive only**. The app checks for
receipts and incoming texts with the chat closed. Later drafts stay
queued. If a receipt arrives, choose **View queued replies** to see
what remains. A missing receipt does not prove the reply failed.

If your account’s device list changed, you can still check for a
receipt while sending and retries are paused. Once the first reply is
confirmed, review any unsent drafts and renew access before sending.

Before you send, **Unread updates** lists new texts and unseen replies
from your other devices that this phone has already saved. Tap **Read
saved activity** for the chat you want. Enter your passphrase in the
reader to see the updates. Opening the reader cancels the send
confirmation and keeps queued drafts on this phone.

From Android Test `989db4bbb319`, you can check those updates
while writing a new reply. Tap **Read saved activity**. In **Read beside
your draft**, check the full contact ID and enter your phone passphrase.
The page opens above your draft with the oldest unread update in
focus. Reading marks that page as read on this phone. It leaves your
draft unsaved and clears any previous permission to send. Tap
**Keep writing** or press Back before confirming to leave the updates
unread.

In builds from current source, you can also read while changing a
queued draft. Open **View queued replies**, then choose **Edit reply**
or **Queue another reply** and start typing. Tap **Read saved activity**
or **Read latest saved messages** and unlock the page. The saved
messages appear below the original reply, and your changes stay in
the editor. This works offline. Confirm the edit or follow-up separately
before leaving the app. Inbox expiry discards unsent drafts.

In Android Test `96e9737996b0`, you can look back at a
conversation even when there are no unread messages. Start a reply
and tap **Read latest saved messages**. Verify the contact and unlock
the page with your phone passphrase. Page 1 has the newest saved
texts. Use **Older saved messages** and **Newer saved messages** to
move through the conversation. Each page needs a fresh unlock and
marks just that page as read. This works offline with the router
blank. **History incomplete** means more updates may be waiting.

You can also check for messages that have not reached the phone yet.
While writing a new reply, select the approved router and tap **Check
for new messages**.
Verify the full contact ID and router key, check the box, enter the
phone passphrase and tap **Receive only**. Keep the app open for
about seven seconds. This checks one chat, sends delivery receipts
and opens the oldest unread page above your draft. A quiet check
leaves the current page in place. Your draft stays in the editor
until you send or queue it separately. Leaving the app can erase it.

In Android Test `7038ead7b4ae`, type a reply, scan the router and
select **Queue for next check**. The corresponding Lab source also
supports **Use lab router** in place of scanning. The address
clears from the send form. **Check for new messages** still lets you
review that router for a separate receive-only check. After the check,
**Queue reply** saves the draft locally. Editing the text clears any
passphrase and confirmation you already entered.

In Android Test `f6062b771c66`, you can also choose **Queue for next
check** before scanning. If this inbox has no saved router, type a
draft and expand **Check for new messages with a one-time address**.
Scan or paste the loopback invitation and tap **Review receive only**.
Check the contact ID and router key, then confirm **Receive only**.
The draft stays in the editor. Tap **Queue reply** with fresh consent
to save it locally. If you switch to sending, enter the router again.

In Android Test `318d98490ccd`, **Check for new messages** also works
while you edit a queued draft or type a follow-up. All replies in
that chat must still be unsent. Review the queue with the approved
router or use a matching saved or Lab address. Check the contact ID
and router key in the prompt before confirming **Receive only**.
The original reply stays visible above the incoming text. Confirm
separately to save your changes. If a reply is awaiting a receipt,
check for that receipt from the queue before starting an edit.

If you opened the queue offline with no saved router, Android Test
`7038ead7b4ae` lets you check without leaving the editor.

1. Start editing an unsent reply or typing a follow-up. Expand
   **Check for new messages with a one-time address** below the draft.
2. Enter the approved loopback address, port and public key or tap
   **Scan router QR code**. For a router on another computer, keep
   [ADB forwarding](#check-a-linked-inbox-with-the-desktop-off) active.
3. Tap **Review receive only**. Compare the contact ID, address and
   key. Confirm with the phone passphrase and tap **Receive only**.

The phone clears the address from the editor. Saving the draft stays
local. To send later, enter the router again and review the send.
This option is absent when a saved or Lab router already applies.

In Android Test `cea2bf3d0c7e`, you can also check a newly
approved inbox before the first text arrives. You do not need to import
contacts or history. The first incoming text opens beside your draft.
If you scanned a router after typing, a receive-only check keeps that
address for the same active inbox. Confirm the send separately.
In `21c48a5416ac`, a quiet check can invalidate an address scanned
after typing. Scan before typing or enter the address manually.

## Use one account on two Android phones

Keep the original vault on the first phone. Start the second phone
with a fresh app profile and a different passphrase. Use disposable
accounts. Two physical phones still need an end-to-end check.
The same app runs on stock Android and GrapheneOS. Use **Wobbegong
Test** for a USB-connected trial, or **Wobbegong Lab** for a direct
connection to a private test router. See the [emulator results](#previous-test-build-results)
for the builds and checks completed so far.

Decide what the second phone should receive for each chat.

| What you want | What to enable | When the first phone can be off |
| --- | --- | --- |
| Names and account IDs only | **Choose contacts without texts** in step 3. Stop after importing the copy. | After the transfer. Copy again to refresh names. |
| New messages and replies without earlier texts | In step 2, start with one chat or [set up several IDs together](#set-up-several-new-contact-ids-together). You can [add another later](#add-another-chat-to-a-linked-phone). | Each chat works once its contact accepts. Keep the router and contact reachable. |
| A notification while the second app is closed | In Lab, [request background checks during setup](#wait-for-inbox-setup). Confirm the inbox count in Android. | Once setup finishes, the original can stay off. Leave the second phone on the same unmetered Wi-Fi and keep the private router running. |
| Earlier texts and later changes from the first phone | [Share chats from Android](#share-chats-from-android), then [sync shared history](#update-shared-history). | Read saved texts offline. Unlock the first phone to sync changes. |

You can enable both shared history and a live inbox for a chat.
Each needs its own approval. Never copy the original vault to set
up the second phone.

Use the same APK on both phones. Keep their roles separate.

| Device | Network mode | First action |
| --- | --- | --- |
| Original phone | **Router only** | Create or unlock the account, then connect to the test router. |
| Second phone | **Phone only** | Tap **Link device** in a fresh profile and choose its own passphrase. |
| Test contact | Connected to the same router | Verify the original account and accept each linked inbox separately. |

Choose one connection method for both phones.

- **Wobbegong Test with USB debugging.** [Install the ARM64 or universal APK](#install-on-a-disposable-test-device)
  on each phone. Start a [Linux test router](../wobbegong-secure/README.md#test-linked-texts-through-one-router).
  Run the [ADB reverse command](#check-a-linked-inbox-with-the-desktop-off)
  twice, once per phone serial, using the same router port. Keep both
  connected to the host. On the first phone open
  **Chats → NET**, choose **Router only**, save and restart. Unlock,
  open **NET → Connect another router** and paste the full loopback
  invitation. In Android Test `f9fb7de064ba`, you can also tap **Scan
  router QR code** with the address field empty. Compare the full
  address and key with the router operator, then tap **Connect**.
- **Wobbegong Lab without USB debugging.** Install the [same pinned
  ARM64 Lab build](#use-a-private-router-on-an-arm64-test-phone) on
  both test phones. [Connect the original phone](#connect-an-original-android-account-to-the-lab-router)
  to the private router. Keep the router and contact online. For one
  chat, follow the Lab instructions in step 2 to skip both router scans.

1. Leave the second phone in **Phone only** mode. Connect a test
   contact to the same router. On the first phone accept their
   invitation, compare all 60 safety digits independently and verify
   the chat on both sides. Exchange two messages before linking so
   you can check that they stay on the first phone.
2. On the second phone, tap **Link device** and create the request.
   On the first phone, [scan the request and the separate device ID](#approve-a-new-device-from-an-android-phone).
   Compare all eight groups before approving. On the second phone,
   scan the approval and then the original account ID separately.
   Compare the full account ID and enter the second phone’s passphrase.

   **New messages without a contact copy.** Tap **Confirm account link**.
   On both phones, tap **Set up new messages only**. On the first phone,
   choose the verified chat. On the second phone, [scan the contact
   ID](#scan-a-contact-id-for-new-messages). Compare it with the first
   phone. To include another chat, tap **Add another contact ID** on
   the second phone. Select the next verified chat on the first phone
   and scan its ID on the second. [Check the full list](#set-up-several-new-contact-ids-together)
   before choosing the router for your build.

   - **Lab** — Tap **Use lab router** on the second phone and **Use
     lab router for approval** on the first. If the latter is missing,
     check that **NET** shows the saved Lab router connected in **Router
     only** mode. Reopen **Manage device… → Set up new messages only**
     and review the chat again.
   - **Test** — Show the router QR on the first phone and scan it on
     the second. Tap **Use this router for approval** on the first.

   Compare the full address and public key before continuing. Create
   the private inbox requests on the second phone. On the first phone,
   [scan and approve each request](#approve-a-linked-inbox-from-an-android-phone)
   against the matching chat. Choose **Review another request** for
   each remaining ID.
   On the second phone, [wait for setup](#wait-for-inbox-setup) while
   the contact [accepts the device](#accept-a-contacts-linked-device-on-android).
   If you restarted the second phone, choose **Use lab router** in
   Lab or scan the router code again in Test.
   Once the phone can reply, go to step 6.

   **Copy contacts first.** Choose **Confirm and request a one-time
   copy**. Leave the request QR code visible. If you already confirmed
   the link, choose **Update devices or read a conversation →
   Request an update**.
   In Android Test `f9fb7de064ba`, **Prepare a one-time copy** opens
   this form on an empty link. Use **Continue pending update** if you
   already have an unexpired request.
3. On the first phone, compare the full device ID with the second
   phone. Tap **Choose contacts without texts** below the approval.
   In Android Test `3f253387995d`, you can also return after a restart.
   Under **Approve a device or revoke a link**, select **Manage device…**
   beside the matching device and tap **Choose contacts without texts**.
   No names are preselected. Find contacts by name or account ID and
   check up to 16. A search always keeps checked contacts visible.
   Tap **Review selected contacts** and check each full ID.
   If the shortcut is missing, open a verified chat and
   choose **Inspector → Security → My devices**. Confirm the review,
   compare the device ID and tap **Copy contact without texts**.
   Check the selected name and ID and add any other verified contacts.
   Tap **Scan update request** and scan
   the second phone’s code. Enter the original
   passphrase and choose **Create encrypted copy**. On the second phone,
   [scan the encrypted copy](#scan-an-encrypted-update) and choose
   **Import update** with its own passphrase. Compare each full ID.
   For one or two eligible contacts, tap **Set up this inbox** beside
   the person you want. For three or more, check up to four who use
   the same router and tap **Review**. If there are more than four,
   search by name or ID. Checked names stay visible. This list only
   includes contacts from the new copy. With two to four eligible
   contacts, **Review all** selects the entire group. Review sends
   nothing. Check the selection before choosing a duration.
   If the shortcut is missing, open **Linked inbox · Preview → Request a linked inbox**
   and enter the full contact ID or choose **Saved contact**.
4. To set up several inboxes on the same router, check up to three more
   saved contacts by full ID under **Request other inboxes too**.
   Only contacts without shared history or an existing inbox are eligible.
   Leave the boxes empty to request just one. Choose a duration.
   After a contacts-only copy, the first phone
   offers **Show router QR code** below the encrypted copy.
   Choose the saved, connected router you
   share with the contact. On the second phone tap **Scan router QR
   code** and scan this separate code. If the shortcut is missing,
   enter the loopback invitation in Test or tap **Use lab router** in
   Lab. Compare the address and full key with the first phone before
   confirming. For multiple requests, tap **Show private request** beside
   the first ID. Check the request number, name and full ID before
   showing the four inbox request QR codes. Nothing is sent automatically.
5. On the first phone, look below the router QR. If you copied several
   contacts, select the one on the second phone’s request and compare
   the full ID. Tap **Use private inbox request**. This closes
   the copy and fills in the contact, device and router for review.
   If the button is missing, use **Inspector → Security → My devices**
   in the verified chat. Compare both IDs and the full router key, then
   [scan the request and approve it](#approve-a-linked-inbox-from-an-android-phone).
   For several requests, finish sharing the current approval. Tap
   **Next contact** on the second phone. This closes the current QR
   code. Compare the next full ID before opening that contact’s codes.
   **Previous contact** goes back without extending the deadline.
   On the original, choose the matching
   verified contact below the approval, compare the full ID and tap
   **Review another request**. Repeat for each code.
   On the second phone, tap **Review inbox after approval** or
   **Review inboxes after approval** when finished. Opening this review
   clears the codes. If the second app restarted, follow
   [Resume a private inbox](#resume-a-private-inbox) below.
   When ready to check, ask each contact to [accept the device](#accept-a-contacts-linked-device-on-android).
   Check each inbox on the second phone within one minute of acceptance.
   If one chat is ready first, use **Wait for setup** for the remaining
   inboxes. Confirm the IDs and router again. You can also close the
   app and [finish setup later](#resume-a-private-inbox).
6. Close the first app. Keep the router and contact online. Have the
   contact send a new test text. On the second phone, choose **Receive
   only**, then **Send from this device**. Confirm that the two earlier
   messages stayed off the second phone. Reopen the first app and
   check each chat. Each new message should appear once. Only replies
   sent on the second phone should say **Sent from a linked device**.
   If you used ADB reverse, remove the test mapping from each phone
   when finished.

### Add another chat to a linked phone

Keep the existing device link. Use Android Test `a367d1dd3ca8` or a
compatible newer build for the shortcut below. In `c42f2dc4bb33`,
choose **Linked inbox → Request a linked inbox** instead.

1. On the original device, open **Manage device…** for the linked
   phone and choose **Set up new messages only**. Select the verified
   contact and [show the contact ID](#scan-a-contact-id-for-new-messages).
2. On the linked phone, finish any open inbox review or draft. Open
   **Find a saved conversation** and clear the search. In Android Test
   `cea2bf3d0c7e`, tap **Scan one contact ID** or paste the full ID.
   A scan only searches this phone. It leaves chats closed and sends
   nothing. Check the full ID, then tap **Set up this ID for new
   messages**. If the chat already appears, use its own controls.
   In older builds, tap **Add another chat** to scan or enter the ID.
3. Compare the full ID on both devices. Choose the router again, check
   the duration and create the [private request](#check-a-linked-inbox-with-the-desktop-off).
   The original device must approve this chat and the contact must accept.
   [Wait for setup](#wait-for-inbox-setup) on the linked phone. This
   request leaves earlier texts on the original device.

### Search several IDs on the linked phone

In Android Test `6f81e8d73696`, close any open inbox or history review.
Open **Find a saved conversation**, clear the search and tap
**Scan one or more contact IDs**. Use the original
device’s [contact QR](#set-up-several-new-contact-ids-together) for up to
four chats. You can also paste full IDs separated by commas without
spaces. Android Test `b89b5fbe7c51` supports one ID at a time in search.

Compare the full IDs below the search field. Scanning searches this
phone without opening chats, sending requests or copying messages.

- For a saved chat, choose an action beside its ID. A group setup
  review includes only pending IDs from this search on the same router.
- For an unfamiliar ID, tap **Check this ID**. If it differs from a
  saved ID only by letter case, compare it with the original device
  before proceeding.
- To combine a copied contact and a new ID in Android Test `bfee26c54d94`,
  use [Set up new messages only](#choose-copied-contacts-and-new-ids-from-search).
- If several IDs are new and no copied contact is available, tap
  **Choose from 2 new IDs** (the count varies). Select only the chats
  you want on one router, then tap
  **Review**. Check the router and confirm separately. Each chat
  still needs approval from the original device and the contact.

Tap **Clear IDs** to return to the full list with your current filters.

### Find approved chats again

With Android Test `12e311486bd3` on both phones, the original phone can
make a fresh search QR after inbox approval. You can discard the setup QR.
Android Test `6f81e8d73696` still needs the setup QR or typed IDs.

1. On the original device, choose **Manage device… → Review inbox
   approvals** for the linked phone. Confirm the local review. An
   approval here does not tell you whether the contact accepted.
2. Open **Find approved chats on the linked phone**, choose up to four
   verified chats and tap **Review**. Compare the device and full IDs.
   Enter the original vault passphrase again, confirm and tap
   **Prepare search QR**. If any approval expires, review the list again.
3. Tap **Show search QR** privately. Anyone seeing it can associate the
   selected public IDs. The code contains no names, messages or keys
   for accessing the account.
4. On the linked phone, close any inbox or history review. Clear
   **Find a saved conversation** and tap **Scan one or more contact IDs**.
   All IDs must already be on this phone. If one is missing, check the
   device and choose the chats again. Scanning only searches this phone.
   To request new inboxes use [the setup QR](#set-up-several-new-contact-ids-together).

In Android Test `7dbd6bf57fde`, if an ID disappears while you’re viewing
search QR results, the phone hides the whole selection. Tap **Clear IDs**
and check the current list before scanning again.

### Set up inboxes from search

In Android Test `00c090fd1b8c` and the development Linux client, use
**Find a saved conversation** to start receiving new texts in selected
shared chats. This lets you keep receiving them while your original
device is offline. You can also return here to finish pending requests.

1. Turn off **Ready to message only** and **Unread only**. Search by
   name or account ID, scan saved IDs or leave the search blank.
2. For chats that already share history, expand **Set up inboxes for
   shared chats**. It appears when at least two matching chats can
   request delivery together. For one chat, tap **Set up this inbox**
   beside its ID. Finish any pending device update first.
3. Select up to four chats from one group and tap **Review**. Check
   each full ID, the router and the duration. Keep the original device
   unlocked on that router. Enter the linked device’s passphrase and
   confirm **Send new inbox request**. The original device and each
   contact must approve.
4. Once the original device has approved, it can go offline. Return to
   search and expand **Wait for inbox setup**. Select only the pending
   inboxes you want to check in one group. This also works for an
   inbox requested by private code. Check the IDs and router again.
5. Enter the linked device’s passphrase and confirm **Receive only**.
   Keep the app open for up to 30 seconds. The default summary leaves
   texts unread and replies queued. For a contact who accepts later,
   [wait again](#wait-for-inbox-setup) for that inbox.

Changing the search or a selected chat’s access or saved router
requires a new review. Searching and reviewing send no requests.

### Recover selected inbox requests after a restart

Reopen the saved link. In Android Test `f7a69dd20e65` and the Linux
development client, tap **Choose pending inboxes** under **Finish
inbox setup** when at least two are waiting. This clears the previous
search and filters and opens the picker with nothing selected. You
don't need to enter the IDs again. In Android Test `bfee26c54d94`,
open **Find a saved conversation** and expand **Wait for inbox setup**.

Compare the full IDs and choose up to four pending chats in one group.
For example, if you already gave the original device two of five codes,
select the other three.

- **Review 3 inboxes** checks for approvals and new texts. Use this
  first if the contacts may already have accepted.
- **Review 3 private request codes** prepares a local review. Check
  the original router and duration, confirm with your passphrase and
  show each code privately to your original device.
- **Review retry for 3 requests** lets you resend requests for shared
  chats through the online, unlocked original device. The original
  approval deadline still applies.
- **Renew missed setup** appears for eligible shared chats after the
  approval deadline. Choose the new duration and ask the original
  device and each contact to approve again.
- In Lab `131484b2687d`, **Renew missed setup privately** prepares new
  codes for up to four chats without shared history. Check the inboxes
  first in case the contacts approved in time. Select only the chats
  that missed approval, check the router, choose a new duration and
  confirm. Tap **Show private request** for each ID and show that code
  to the original device. No codes are sent automatically. If you
  close the app first, [reopen the private codes](#recover-several-private-renewal-codes-after-a-restart)
  before the new approval deadline.

The count follows your selection. Requests on the same router can have
different deadlines or permissions. If only the inbox check appears,
try one chat at a time. Changing the selection requires fresh consent.

### Choose copied contacts and new IDs from search

In Android Test `bfee26c54d94` and the Linux development client, use
**Find a saved conversation** to request new texts without copying
earlier messages. Both clients can include exact new IDs in the same
review as copied contacts.

1. Turn off **Ready to message only** and **Unread only**. Search by
   name or paste full IDs separated by commas. On Android you can also
   scan the original device’s [contact QR](#set-up-several-new-contact-ids-together).
2. Expand **Set up new messages only**. It appears for two or more
   eligible matches including at least one copied contact. Active
   inboxes and chats with shared history stay separate.
3. Compare the full IDs and select up to four contacts on one router.
   Tap **Review**. Use **Change contacts** to start the selection again
   with the router, passphrase and consent cleared.
4. Check the router and duration, then confirm with the linked device’s
   passphrase. Show each private request code to the original device.
   Each contact must accept separately. Return to **Wait for inbox setup**
   to finish receiving messages.

### Check inboxes from search

In Android Test `6f81e8d73696`, you can collect new messages for just the
chats you choose while the original app is closed. The router must
still be reachable. This option also works without scanning a code.

1. Open **Find a saved conversation**. Turn off **Ready to message only**
   and **Unread only**. Search by name or ID, scan a group of IDs or
   leave the field blank to see all saved chats.
2. Expand **Check for new messages**. The count shows how many matching
   inboxes are ready. If a chat still needs approval or renewal, use
   its individual controls below. Different router keys or conflicting
   saved addresses have separate groups.
3. Select up to four inboxes in one group and tap **Review**. Compare
   each full ID and the router. If the address is missing, choose or
   scan the matching router. Changing the search requires a new review.
4. Enter this phone’s passphrase and confirm **Receive only**. The
   default summary leaves new texts unread. The phone acknowledges
   incoming messages and keeps queued replies on this device.

### Read an update from the summary

In Android Test `658ed5d0da57`, inbox checks and shared
history summaries show both new texts and unseen replies from your
other devices. If several chats have updates, compare the full ID
beside each name.

Tap **Read oldest update** for one chat. Enter this phone’s passphrase
and tap the first read button to open the page with the earliest unread
text or linked reply. This works offline once the messages are saved.
Other chats stay unread. To start at the latest page instead, choose
**Read saved copy**.

### Update shared history from search

In Android Test `6f81e8d73696`, open **Find a saved conversation**. Search
by name or ID, or scan up to four contact IDs from the original device.
Expand **Update shared history** to see matching chats already shared
with this phone. Each group uses one original device and one verified
router. The router for new messages may be different.

Select up to four chats in one group and tap **Review**. Check the full
IDs and router, then bring the original device online and unlock it.
Reenter the phone passphrase and confirm **Sync shared history**. The
default summary leaves new messages unread and drafts queued. If only
some chats finish, review and retry just the unfinished selections.

### Renew inboxes from search

Use **Find a saved conversation** to renew several
chats before access ends. Turn off **Ready to message only** and
**Unread only**. Search by name or ID, scan the approved chat IDs or
leave the search blank. Review pending replies and unfinished renewals
separately. For one chat, use **Renew this inbox**.

#### Send requests through the original device

In Android Test `00c090fd1b8c` and the development Linux client,
**Renew through original device** appears when at least two matching
inboxes share history with the same original device and use a compatible
router. Keep the original device online and unlocked.

1. Expand **Renew through original device**. Compare full IDs and
   deadlines. Choose up to four inboxes in one group and tap **Review**.
   Changing the search requires a new review.
2. Choose the router, duration and reply sharing setting. Enter this
   device’s passphrase and confirm **Send renewal request**. Replies
   pause in the selected chats until their renewals finish.
3. On the original device, check each request and choose **Approve and
   send renewal**. Each contact must accept separately. On the linked
   device, [check for confirmations](#check-renewal-confirmations-from-search).

#### Exchange private codes

1. In Android Test `7dbd6bf57fde` and later, expand **Renew by private
   code**. It appears when at least two matching inboxes can renew
   together. This also works for chats without shared history.
2. Check the full IDs and access deadlines. Choose up to four inboxes
   in one router group and tap **Review**. Changing the search requires
   a fresh review.
3. Choose the matching router, duration and reply sharing setting.
   Enter this phone’s passphrase and confirm **Renew inbox**. Show each
   [private renewal request](#scan-a-private-renewal-request) to the
   original device. Each contact must accept separately. The existing
   deadline stays in effect until you finish renewal on this phone.

### Check renewal confirmations from search

In Android Test `658ed5d0da57`, open **Find a saved conversation**
and turn off **Ready to message only** and **Unread only**. Search by
name or ID or leave the field blank. The original app can stay closed
once it has approved the requests.

1. Expand **Check renewal confirmations**. It appears when at least
   two matching renewals were requested together and use compatible
   router addresses. For one chat, tap **Check for confirmation** by
   its ID. On earlier builds, [check at sign-in](#check-a-renewal-at-sign-in).
2. Compare the full IDs and **Finish by** times. Choose up to four
   inboxes from one group and tap **Review**. If the old address has
   expired, enter or scan the original router again.
3. To collect incoming texts too, select **Receive setup and new texts
   after renewal**. Enter your phone passphrase and confirm **Check for
   confirmation**. Your replies stay queued.
4. If only some contacts have confirmed, **Review pending confirmations**
   selects just the unfinished chats from this check. If a contact
   accepted over a minute ago, ask them to [retry the confirmation](#renew-or-retry-delivery-as-the-android-contact).

### Enter several contact IDs without a camera

Android Test `f7a69dd20e65` and the Linux development client accept
a list even if you just confirmed the account link and have no saved
conversations.

1. On the original device, choose **Set up new messages only → Choose
   chats together**. Review two to four verified chats and confirm the
   local review. Open the contact QR to see the same IDs as a list.
   Keep the list private. Anyone who sees it can associate these IDs.
2. On the linked device, choose **Set up new messages only**. Leave the
   single ID and router blank. Expand **Enter several contact IDs**,
   enter one full ID per line or separate them with commas, then tap
   **Review contact IDs**. The app checks the list locally. To switch
   to the camera, clear the list first.
3. Compare the full IDs. Select only the chats you want on one router.
   Nothing starts selected. Pending requests and chats that share
   history have separate reviews. Choose **Review**, check the router
   and duration, then confirm with this device’s passphrase.
4. Show each private request to your original device before opening
   **More from this list → Review remaining IDs**. This closes the
   displayed codes and clears the router, passphrase and consent.
   Each inbox needs approval from the original device and the contact.

### Set up several new contact IDs together

In Android Test `9a7c56ad93d1` and the matching Linux client, a linked
device can request new messages from two to four contacts on the same router
without first importing contacts or history. In Android Test `289913bb4d05`
and earlier, use **Set up new inboxes** separately for saved contacts.

**If you already copied some names**, Android Test `d412391998a3` lets
you choose saved and new contacts together from one QR. Compare each
full ID, select the contacts that use the same router and tap **Review**.
Nothing starts selected. Existing inboxes and shared chats stay out of
the private request list. You can review them in **Find a saved conversation**.

**If some scanned chats already share history**, follow
[Use one scan for shared and private chats](#use-one-scan-for-shared-and-private-chats).

For a mix of saved and new contacts, **Change contacts** returns to
the list without another scan and clears the router and confirmation.
Check the router and duration once, then confirm as in step 3. If any
ID is no longer new or saved as shown, the whole operation stops.
Each contact still needs a separate approval and acceptance.

**To revise a scanned list**, Android Test `464285be7c71` also
offers **Change contacts** when you choose only saved contacts or only
new IDs. This reopens the original QR list with nothing selected. For
example, to leave out the first ID in an all-new QR, tap **Change
contacts**, select the remaining IDs and tap **Review**. Do this before
submitting. Closing the form clears the list.

**Without a group QR**, Android Test `d412391998a3` lets you enter, paste
or scan one new ID at a time. After entering one to three new IDs,
tap **Include saved contacts** before choosing the router. This option
appears when a saved contact is eligible. Only the new IDs you entered
start selected. Choose up to four contacts in total, compare their full
IDs and tap **Review**. If you tap **Change contacts**, reselect the
saved contacts you want. Continue at step 3.

**One QR for several IDs.** Use universal Android Test `a6f36d3a06a1`
on the linked phone and the same version of Android Test or the Linux
client on the original device. You can replace steps 1 and 2 below with
one scan. Android Test `9a7c56ad93d1` scans one ID at a time.

- In Android Test `b89b5fbe7c51` and the next Linux build, start on the
  original device below the approval once the other device confirms the link.
  Tap **Set up new messages only → Choose chats together** before
  selecting an individual chat. Select up to four verified chats. With
  more than four available, search by name or ID. Selected chats stay
  visible. Tap **Review**, check the device and contact IDs, then enter
  the original passphrase and confirm the local review. If a selected
  chat already has an approval, the app lists the matching chats and
  withholds the QR. If two chats still need approval, for example, tap
  **Review the remaining 2 chats**. Check the shorter list and confirm
  again to get a code for just those IDs.
  An existing approval does not tell you whether the contact accepted.
  In Android Test `d55732540a10`, use the following route instead.
- On the original Android or Linux device, open **Manage device…**
  for the confirmed link. To see which chats still need setup, choose
  **Review inbox approvals**, confirm the local check and open **Set up
  more chats**. Choose up to four verified chats and tap **Review**.
  If the shortcut is missing, use **Set up new messages only** and
  **Include more IDs in this QR code**. Check the device and contact
  IDs, authenticate again, then reveal the QR.
  Show it privately. Anyone who sees it can associate the public IDs.
- On the linked Android phone, open **Set up new messages only** with
  an empty list and no router selected. Tap **Scan one or more contact
  IDs**. If all IDs are new, compare each full ID and remove any you
  don’t want. Scanning doesn’t save contacts, copy messages or send
  a request. For a shared chat, follow the
  [mixed setup steps](#use-one-scan-for-shared-and-private-chats).
  For private requests, continue at step 3. You can
  show the resulting requests in any order.
- On the original device, use **Contact on the linked phone’s inbox
  request** to match the full ID beside the code the phone is showing.
  Choose **Use this router for approval** under the router QR or
  **Use lab router for approval** on a configured Lab phone. If you
  enter the router yourself, choose **Use private inbox request**.
- With a connected saved router, finish sharing each approval before
  choosing **Review request for** another listed chat. This clears the
  previous code and keeps the device and router. Check the next ID
  and duration, scan or paste its own request and confirm again.
  Skip any ID you removed on the linked phone. The original list
  shows possible requests and cannot tell which ones the phone created.
  Closing the form or refreshing the device list clears these shortcuts.

1. On the linked device, choose **Set up new messages only** or
   **Add another chat**. Enter the first verified contact’s full ID or
   [scan it on Android](#scan-a-contact-id-for-new-messages).
2. Before choosing the router, tap **Add another contact ID**. The
   first ID stays on screen. Enter or scan the next ID. Repeat for up
   to four contacts. If you opened an extra field, tap **Use listed IDs**.
   Compare every full ID against the original device. Use **Remove ID**
   to correct the list. Closing the form discards unsubmitted IDs.
3. Choose the router and duration once. Confirm with the linked device’s
   passphrase. The app creates a private request for each ID in one
   operation. If one ID conflicts with an existing request, the other
   requests in this operation are discarded too.
4. Match the ID beside each code with the original device’s verified
   chat. Have the original device approve each request and each contact
   accept separately. If the linked app closes, reopen the link and use
   **Finish inbox setup → Review 2 private request codes** (the count
   varies) within the original 15-minute approval window.

#### Resume inbox setup from a scan

In Android Test `b89b5fbe7c51`, reopen the link and scan the same
contact ID code again if the original device still shows it.
Use **Linked inbox → Request a linked inbox** with empty contact and
router fields. Scan one ID or a group, then open **Resume inbox setup**.
The phone lists only the scanned requests still awaiting approval.
New contacts are listed separately. Opening a review clears other
selections from the scan.

- If you still need to show a private code, choose **Review private
  request code** or the corresponding group. For a request sent over
  the shared history route, use **Review request retry**.
- If the requests are already with the original device, choose
  **Wait for setup**. Only inboxes that the vault can match to one
  router are grouped. Check each ID and the router before confirming.

Scanning sends nothing and keeps the original deadline. If the code is
gone or the approval window has closed, use **Finish inbox setup**.

#### Use one scan for shared and private chats

For example, your linked phone already shares history for two chats.
You want new messages in both and in a third chat whose earlier texts
should stay on the original device. Use Android Test `8f8de9042d38`.
Finish any pending encrypted update first.

1. **On the original device**, [show one QR for the three verified
   IDs](#set-up-several-new-contact-ids-together). Keep the app unlocked.
2. **On the linked phone**, scan the QR. Open **Set up inboxes for
   shared chats**, select the two chats in the same group and tap
   **Review 2 chats**. Compare the IDs, router key and duration.
   Confirm **Send new inbox request**.
3. Open **More from this scan → Review remaining IDs**. Choose the
   third ID and tap **Review 1 inbox**. Check the router and duration
   again, confirm and show the private request to the original device.
   Moving to another group closes any displayed codes. Closing the form
   clears the scan. Neither action extends the approval deadlines.
4. **On the original device**, approve the private request and give
   the approval privately to the third contact. Open **Review received
   requests** for the two shared chats and approve each separately.
   Once all three approvals have been handed off, you can close the
   original app. Leave the router running.
5. **On the linked phone**, if all three requests used the same router
   address and key, tap **Wait for setup · 3 inboxes from this scan**.
   Verify all three IDs and [confirm the wait](#wait-for-inbox-setup)
   as the contacts accept. If only two accept, the next wait offers
   just the third inbox. For different routers, check each group separately.

On Android Test `464285be7c71`, scan the QR again after submitting
each group. You can still use **Change contacts** before submitting.

### Name a chat on the linked phone

On builds with **Name this chat on this device**, you can give a
saved conversation a private name even if the original device is off.
In Android Test `12e311486bd3`, you can also name a confirmed inbox
before the first text, even if you skipped copying contacts. In **Find
a saved conversation**, check the full ID and tap **Name this inbox**.
Continue with step 2 below. If setup or renewal is pending, finish it
first. On Android Test `6f81e8d73696`, wait for the first saved text
or copy the contact before naming it.

In Android Test `7dbd6bf57fde`, you can also tap **Name this inbox**
directly in a successful inbox check. In a group, use the button beside
the ID you want. The phone opens the private name form for that ID and
keeps the selected router. Check the full ID before saving.

1. Open **Find a saved conversation**. Compare the full contact ID,
   especially if two contacts use the same name. Choose **Select saved
   copy → Name this chat on this device**. If the only label is an ID,
   Android Test `268fd5dda568` also offers **Name this chat**
   directly in the list.
2. Enter up to 64 characters and this phone’s passphrase. Tap **Save
   private name**.
3. Search by the new name or the full ID. To undo the change, reopen
   the same panel, enter the phone’s passphrase and tap **Use original
   name or ID**.

The name stays in this phone’s encrypted vault. It doesn’t change
permissions or mark messages read. Removing the saved copy also removes
the name.

### Review inboxes at sign-in

This shortcut is available in Android Test `9b69f934c1d2`.
Once the original device and your contacts have approved delivery, the
original device can stay off.

1. In **Phone only** mode, enter this phone’s passphrase and tap
   **Review inboxes for new texts**. This step works offline and leaves
   saved messages unread.
2. If several groups appear, compare the full contact IDs and choose one.
   In Android Test `d5d1a9a622b7`, you can also pick across
   suggested groups on the same verified router. For example, open
   **Choose up to 4 of 5 inboxes** to check just the first and fifth.
   Search by name or ID, check both full IDs and tap **Review 2 inboxes**.
   Selected chats stay visible as you search. Conflicting saved router
   addresses stay separate.
   Each review covers up to four ready inboxes on one router. A single
   group normally opens directly. In Android Test `2cfe5f11883b`, ready
   chats take priority over pending setup. If you need another chat,
   open **Finish inbox setup** and choose **Wait for setup** by its ID.
   Android Test `1ad38e869a41` lists these choices together at sign-in. For example,
   choose **Review 1 inbox** to receive texts in a ready chat or
   **Wait for setup · 2 inboxes** to check just the two pending chats.
   Check the IDs again before confirming. The wait lasts up to 30 seconds.
   If you're waiting for a renewal, see [Check a renewal at sign-in](#check-a-renewal-at-sign-in).
   In Android Test `0df089f6442e`, if no inbox is ready and setup is
   pending, a single setup group opens with **Wait up to 30 seconds
   for setup** selected. For multiple groups, compare the full IDs under
   **Finish inbox setup** and tap **Wait for setup** for one group.
   [Review the router and confirm the wait](#wait-for-inbox-setup).
   In Android Test `6f8adc2c2231`, if you copied only contacts and
   closed the app before requesting an inbox, **Set up new inboxes**
   opens with nothing selected.
   Choose up to four contacts on one router and tap **Review**.
   Check the full IDs and [request the inboxes](#link-an-android-phone-to-a-linux-account).
   Your original device and the contacts must still approve them.
   In Android Test `2f30541d7c9b`, if you shared history and closed the
   app before requesting your first inbox, compare the full IDs and tap
   **Review setup** for a group. Keep the original device unlocked. Check the
   router and duration, enter this phone’s passphrase again and confirm
   **Send new inbox request**. The original device and each contact
   must approve. For contacts without shared history, use **Set up new
   inboxes** separately.
   The remaining steps apply to an inbox that is already approved.
3. Check the selected chats and router. Android Lab builds from this
   source can fill the built-in address when the vault confirms the
   same router key for every selected inbox and no saved route conflicts.
   If the address is blank, choose a matching saved router when offered,
   scan it or enter it yourself.
4. When online, enter the phone’s passphrase again, confirm the exchange
   and tap **Receive only**. The default summary leaves messages unread.
   This check acknowledges incoming texts and leaves drafts queued.
5. In Android Test `289913bb4d05`, if your inboxes
   use different routers, open **Unchecked since sign-in** below the
   result. Pick the next group by its full IDs and repeat steps 3 and 4.
   Each group needs its own router review and confirmation. Interrupted
   checks stay on the list. Signing in again starts a new list.

### Check a renewal at sign-in

In Android Test `289913bb4d05`, the open link lists
inboxes that expire within five minutes. Expand the reminder, check
the full ID and local deadline, then tap **Review renewal**. If you
already requested renewal, tap **Review renewal confirmation**.
Both options open a form. You still need to confirm the exchange.
Allow time for the original device and contact to approve.

In Android Test `f6062b771c66`, the reminder groups up to four compatible inboxes.
Check every ID, then choose **via desktop** for a shared route or
**by code** for a private handoff. Choose the router and duration
before confirming. Each contact still has to approve. You can also
review any one inbox below the group.

In `b5b3991be409`, if you requested several renewals together, expand
the same reminder and tap **Review 2 confirmations** (the count varies).
Compare the full IDs. If access ends while the form is open, review the
remaining requests again under **Finish inbox setup**. Check the
**Finish by** time, then scan or enter the router again if its saved
address expired. You can also use **Review inboxes for new texts**
at sign-in. Checking for confirmation leaves drafts queued.

If a reply might already have arrived, use **Check for receipt ·
Receive only** first. This checks one inbox without resending.
Unsent drafts have a [separate warning](#write-a-reply-while-disconnected).
In `f6062b771c66`, that warning also offers a receipt check if an
earlier reply is awaiting confirmation. Drafts stay queued.
These reminders appear while the link is open.

Use Android Test `1ad38e869a41` or later. On Android Test `2f30541d7c9b`,
use **Linked inbox → Pending inbox renewals** instead.

1. Tap **Review inboxes for new texts** and unlock the saved link.
   Look for **Review 1 confirmation** or a group such as **Review 2
   confirmations**. A group includes only renewals requested together.
   In `2cfe5f11883b`, a ready inbox or pending setup takes priority.
   If another chat opens, use **Linked inbox → Pending inbox renewals**.
   Android Test `1ad38e869a41` lists ready inboxes, setup waits and eligible
   confirmations separately. Choose the confirmation beside the ID you
   want to renew. Expired choices disappear without opening another chat.
2. Check every contact ID and choose the review. If the saved address
   expired, check the original router invitation and enter or scan it
   again. Opening the review sends nothing.
3. To collect new messages at the same time, select **Receive setup and
   new texts after renewal**. Otherwise the app only checks for signed
   confirmations. Enter your phone passphrase, confirm the exchange
   and tap **Check for confirmation**. Drafts stay queued either way.

If a contact accepted over a minute ago, ask them to
[retry the confirmation](#renew-or-retry-delivery-as-the-android-contact).
Use **Pending inbox renewals** to review older requests or changes to
the device list individually.

### Find unread chats

This shortcut is available in Android Test `268fd5dda568`.
It works offline in **Phone only** mode.

In Android Test `b5b3991be409`, you can skip the filter. Open **Find
a saved conversation**, search for the name or ID and tap **Read
oldest update** beside the correct ID. The first button below the
passphrase now matches Enter. To start on the latest page instead,
choose **Select saved copy**.

1. When several chats have updates, tap **Find unread chats** above
   the reminders. This clears the search. To keep a search, open **Find
   a saved conversation** and select **Unread only** instead.
2. Search by name or account ID. Each chat counts once, even if it has
   both incoming texts and unseen replies from another linked device.
3. Tap **Read oldest update** and check the full contact ID. Enter this
   phone’s passphrase and press Enter. If the keyboard has no Enter key,
   tap **Read new texts** for incoming messages, **Read linked replies**
   for replies from another device or **Read oldest activity** when both
   are present. The reader opens the page with the oldest unread update
   in that chat.
4. Tap **Back to conversations**. The search and filter stay in place.
   Reading clears reminders for the displayed page only. Turn off
   **Unread only** to see every saved chat or add another one.

### Wait for inbox setup

Once the original device has approved the request, it can go offline.
Keep the test router and the contact’s app running. On the linked phone,
start the wait when the contact is ready to accept.

1. After sharing the request codes, tap **Wait for setup · 1 inbox**
   below the request. This closes the codes. For multiple requests,
   check the count and each contact ID. If you reopened the app, look
   under **Finish inbox setup** and choose the router again. To choose
   individual pending chats, [wait from search](#set-up-inboxes-from-search)
   on builds that offer it.
2. Compare the full router address and key. Check that **Wait up to
   30 seconds for setup** is selected. Enter the linked phone’s
   passphrase, confirm and tap **Receive only**. Keep the app open.
   This sends receipts and leaves drafts queued. Chats stay closed
   unless you choose to open one.
3. If a contact is still deciding, wait again for the remaining inboxes.
   If more than a minute has passed since acceptance and you still
   cannot reply, ask the contact to [review the setup retry](#renew-or-retry-delivery-as-the-android-contact).
   Start the wait again when they confirm. A receipt or a new text
   can clear the retry option. In that case, check the inbox first.

In **Wobbegong Lab** build `3ff17ee08486`, you can also request
[background checks](#check-linked-inboxes-while-the-app-is-closed)
during step 2. With the lab router selected, leave **Wait up to 30
seconds for setup** on and select **After this check, ask to save
sealed copies**. Keep only the chats you want Android to check while
the app is closed. Tap **Receive only**. If every selected chat is
ready, check the count in the Android prompt before choosing **Close
and check**. A chat you left out can still finish setup in the foreground.

If some selected chats still need acceptance, background checks stay
off. Tap **Review background checks for 1 ready inbox** (the count
varies) to review just the ready chats you selected. Check the IDs
and confirm again. You can return to **Finish inbox setup** for the
remaining chats. This option leaves queued replies on the phone.

On Android Test `4769df6d00a8` and earlier, the direct shortcut may
appear only after a check. Choose **Receive only**, select the pending
inbox and router, then select **Wait up to 30 seconds for setup**.

### Add inboxes to shared chats

Sharing history lets you sync past messages with the original device.
An inbox lets the phone receive new texts while that device is offline.
You can enable delivery for some chats and keep the rest on history
sync alone.

1. Reopen the saved link. For your first inboxes in Android Test
   `d5d1a9a622b7`, tap **Review inboxes for new texts**. If you have five
   compatible chats, open **Choose up to 4 of 5 shared chats**.
2. In Android Test `968220464de0`, once you have an inbox or a pending request,
   open **Set up more inboxes** to see which shared chats are left.
   Finish any pending encrypted update first. In `d5d1a9a622b7`,
   use **Find a saved conversation** and **Set up this inbox**.
3. Choose up to four chats in one group. Check the full IDs and tap
   **Review**. You can do this offline. No request has been sent yet.
4. Unlock the original device. Check the router and duration, enter
   the phone passphrase and confirm. The original device and each
   selected contact must approve. Then [finish inbox setup](#review-inboxes-at-sign-in).

### Resume a private inbox

If the linked app closes after you import contacts, reopen the saved
link. You can continue without copying the contacts again.

**Before you create a request**, Android Test `f9fb7de064ba` shows
**Set up new inboxes**. Choose up to four saved contacts on one router.
If the list has more than four entries, search by name or account ID.
Selected contacts remain visible as you search. If another encrypted
copy is waiting, import or clear it first. Compare the full IDs and tap
**Review 2 inboxes** (the count varies). Choose the router
and duration, then confirm with this phone’s passphrase. In earlier
builds, open **Find a saved conversation** and choose **Set up this
inbox** to start with one contact.

**After you create a request**, you may be able to skip scanning
the router again. For example, if the first chat is ready and you saved
its router, reopen the link and review the pending chat. Look for
**Use matching inbox router** when recovering codes or receiving setup.
Compare the full address and key with the original invitation, then tap
the button. The field stays blank until you choose it. If saved addresses
disagree or the keys differ, use the original invitation.

If the original phone still needs codes, reopen the saved link before
the approval deadline. Under **Finish inbox setup**, choose **Review
private request code** or **Review 2 private request codes** (the count
varies). The group shortcut is available in Android Test `285358d4cdcf`.
Check the full IDs and clear any extra contacts you don’t need. Choose,
scan or enter the original router, confirm the fixed duration and enter the
linked phone’s passphrase. Tap **Get selected private codes** for a
group, then **Show private request** for each ID. Nothing is sent
automatically. The original approval and access deadlines still apply.
For a single missing code, you can also use **Find a saved conversation**
and choose **Review private request code** for that contact. Android
Test `bfee26c54d94` also lets you [recover several selected codes from search](#recover-selected-inbox-requests-after-a-restart).

After Android Test `f9fb7de064ba`, the linked app hides a displayed
inbox request and its QR parts when the saved approval window closes.
If both approvals arrived on time, check the inbox. If an approval was
missed, [renew the affected requests](#recover-selected-inbox-requests-after-a-restart)
while inbox access is still valid. The original device and each contact
have 15 minutes to approve again. When the inbox itself expires, reopen
the link to request a new one.

Once the original phone has approved the requests, finish setup as follows.

1. On the second phone, reopen the saved link. Under **Finish inbox
   setup**, choose **Review inbox setup** and check the contact ID.
   Requests on the same router can appear together. For example,
   **Review setup for 2 inboxes** selects both. Compare every full ID
   before choosing the router. If you used **Use matching inbox router**,
   continue at step 4.
2. On the first phone, expand **Show router QR code** below the inbox
   approval. It appears only for the same saved, connected router.
   If you closed the approval, Android Test `f9fb7de064ba` also offers
   **NET → Relay and peer connections → Show router QR code**.
   Choose the exact router used for the request. You can reopen its
   code without creating another contact copy or approval.
   Keep the encrypted approval private for the contact. The second
   phone needs only the separate router code.
3. On the second phone, tap **Scan router QR code**. Compare the full
   address and public key. If the code is unavailable, use the original
   invitation or the matching **Use lab router** shortcut.
4. For one inbox, choose **Open latest messages** to see new texts.
   To reuse the address after a restart, select **Save this router**.
   If contacts are still accepting, you can select **Wait up to 30
   seconds for setup**. Enter the second phone’s passphrase, confirm
   and tap **Receive only**. Keep the app open. Queued replies stay
   on the phone.
   Check the setup status beside each ID. If only one of two inboxes
   is ready, tap **Wait for setup · 1 inbox** to select the unfinished
   chat. Verify its ID and router, then confirm again. If you miss
   the first minute, ask that contact to choose **Retry inbox setup**.
5. Look for **Router saved on this device** for each inbox. Saving requires verified
   setup or delivery. After reopening the link, choose **Find a saved
   conversation → Write a message** and review the filled address.
   You still need to confirm each send.

## Use a private router on an ARM64 test phone

This development option lets an original or linked Android phone use one
private test router without ADB forwarding. The APK contains the router’s
address, port and public key. Keep it inside the lab. Use disposable
accounts and test messages. The router sees network addresses and timing.
Physical phone delivery still needs verification.

1. On a separate Linux test host, follow the
   [isolated network instructions](../../docs/TESTING.md#staging-a-disposable-vm-from-testing).
   Restrict the router listener to the phone and test computers. Set
   `PRIVATE_ADDR` to a private IPv4 address and fixed port on that host,
   and `ROUTER_DIR` to a new private directory outside the checkout.
   Use the experimental Linux build for the router and both test desktops.
   Keep the browser and local API on loopback.

   ```sh
   cargo build --locked -p wbg-daemon --features experimental-remote --bin wbgd --bin wbg --bin wobbegong
   target/debug/wbgd --data-dir "$ROUTER_DIR" --relay --listen-addr "$PRIVATE_ADDR" \
     --no-relay-discovery
   ```

2. Leave the router running. In another private terminal with the same
   `ROUTER_DIR`, save its public pin outside the checkout. Use the
   [Android build setup](#build-on-x86-64-linux) on the build host.
   If the builder is separate, transfer just the pin file privately.

   ```sh
   umask 077
   PIN_FILE=$(mktemp)
   target/debug/wbg --data-dir "$ROUTER_DIR" status |
     python3 -c 'import json,sys; print(json.load(sys.stdin)["relay_peer_spec"])' > "$PIN_FILE"
   python3 clients/wobbegong-android/build.py --abi arm64-v8a --abi x86_64 --lab-router "$PIN_FILE"
   ```

3. Install the resulting `wobbegong-android-lab-…-universal.apk` on
   the test phone. You can use the same file on a disposable x86-64
   emulator that can reach that router. For a smaller phone-only APK,
   omit `--abi x86_64`. Open **Wobbegong Lab** (`org.wobbegong.android.lab`).
   It leaves Wobbegong Test and Trial installations intact. No update
   permission or production signer is used. Disconnect ADB before
   checking delivery. Choose the setup below for this phone.

### Connect an original Android account to the lab router

Use this setup when the phone owns the account or accepts another
person’s linked device. Start with a fresh Lab profile. Keep the
private router running on a computer that will stay on.

1. Create the account on the phone. Open **Chats → NET**, select
   **Router only**, keep strict routing off and tap **Save for next
   launch**. Restart Wobbegong and unlock your vault.
2. Open **NET → Connect another router → Use lab router**. Compare
   the full address, port and public key with the operator’s invitation.
   This step makes no connection. If anything differs, close the form.
3. Tap **Connect**. On later launches the phone can reconnect to the
   saved router. The shortcut is for the first router only. If a router
   is already saved, review its key and connection instead.
4. Use the same private router on both Linux profiles. Continue with
   [approval on the original phone](#approve-a-linked-inbox-from-an-android-phone)
   or [acceptance as the contact](#accept-a-contacts-linked-device-on-android).
   **Choose a saved, connected router** offers the private pin only
   while the exact address and key in this Lab build are live.

### Connect a linked Android phone to the lab router

1. Leave **Phone only** selected.
   [Link the phone](#preview-a-desktop-account-link) as a new device.
   Use the same router on the original device and the contact’s device.
2. Choose what to bring over.

   - **New messages only.** Confirm the link, tap **Set up new messages
     only** and scan the verified contact ID from your original device.
     Follow [the two-phone steps](#use-one-account-on-two-android-phones)
     if both devices run Lab.
   - **Include older messages.** Request shared history during confirmation
     and import the encrypted copy from the original device. On the shared
     chat, tap **Set up this inbox**.

3. Tap **Use lab router**. You can do this immediately or after reopening
   the saved link. The button only fills an empty address and public key
   field. Compare both with the original before confirming. A changed
   address, port or key needs a new Lab build. Sharing history and
   approving inboxes each require separate consent.
4. Follow [the inbox steps](#check-a-linked-inbox-with-the-desktop-off)
   from step 2. With the original desktop off, receive a text and send a
   reply. Confirm delivery on the contact’s desktop before starting the
   original. Check both chats for duplicates, revoke the test link and
   remove only the lab installation when done.

## Share text to a DM

In a development build, choose **Share → Wobbegong** in another Android app.
Close dialogs and stop screen sharing before adding text. The source app
cannot choose a contact.

- **Linked phone.** Reopen your link in **Phone only** mode. Find the
  contact and choose **Write a message** for an active inbox. Select the
  router first if you need to scan it. Tap **Add to draft** and review
  the contact ID, router and text. Choose whether to send or queue, then
  enter the device passphrase and confirm. Adding text clears any previous
  consent. Finish any renewal first. A linked reply holds
  up to 2,048 UTF-8 bytes. Shorten longer text in the source app.
- **Linked phone with replies pending.** Choose **View queued replies**
  for that contact. Check the deadline, enter your passphrase and confirm
  to read the queue offline. Tap **Queue another reply** and then
  **Add to draft**. The earlier replies stay visible in order. Review the
  new text, then confirm **Queue another reply** with your passphrase to
  save it locally. **Cancel follow-up** leaves the earlier replies intact.
  You can have up to eight replies pending. Sending requires a separate
  inbox check.
- **Account created on this phone.** Unlock the vault, open a DM without
  a draft or attachment and tap **Add to draft**. Review the recipient
  and text, edit if needed and tap **Send** yourself.

Tap **Discard** to drop the offer. Wobbegong holds it in memory for up to
two minutes and clears it when the client leaves the foreground. Switching
apps locks Wobbegong and may clear unsent drafts. Android and the source
app may retain the original text.

The share bar accepts plain text up to 4,096 UTF-16 units (some emoji use two).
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

On a fresh phone, tap **Link device** or **Use an existing account on
this device**. On older builds, choose **Link this device to an account**.
Enter a separate passphrase twice and choose **Create device request**.
In newer builds, **Next** or Enter in the first field moves to the
confirmation field. Enter there creates the request if the entries match.

On later visits, the private inbox app opens a blank sign-in form when
it finds a saved link. If you closed the form, tap **Saved link** on
newer builds or reopen **Use an existing account on this device**.
If the phone asks for a new passphrase but you already linked it, tap
**Already linked? Reopen saved link**. Switching clears both fields.
Enter the phone passphrase once and choose **Reopen saved link**.
Earlier builds call this **Reopen saved link or renew expired request**.
Check whether the link is pending, confirmed or revoked. An expired
request gets a new device ID. Compare it again before approval.

In Android Test `d55732540a10`, **Check the expired device ID**
appears only on the screen that renews the request. If you approved the
earlier request, open this section before leaving the screen. Compare all
eight groups with the original device’s list. An unfinished approval
still takes one of the 16 places. Revoke it only if you know it is unused.
Close the section to see the new request and ID. The old ID disappears
when you leave this screen, finish linking or reach the next deadline.

Creating a separate account here hides the link and its chats.
In Android Test `d5d1a9a622b7`, **New account** requires an
extra confirmation when the phone finds a saved link. To keep using
your existing account, tap **Saved link**. This clears the new vault
passphrase and the confirmation.

- To start with names and IDs, [copy contacts without texts](../wobbegong-secure/README.md#copy-contacts-without-texts).
  Select up to 16 verified contacts on the desktop. On the phone,
  import the encrypted update. Choose **Set up this inbox** beside
  a copied contact’s full ID or use **Saved contact** later. Each
  inbox requires separate approval. Existing texts and permissions
  stay unchanged.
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

In Android Test `4b79c17a39e1`, tap **Check devices before
sharing replies** during setup or renewal. Enter this phone’s passphrase
and choose **View saved device list**. Compare the original device and
each approved ID with the list on your original device. This is an
offline copy. If a device is missing or unfamiliar, leave sharing off
and [update the list](#resume-sharing-after-adding-or-removing-another-device).
Tap **Back to inbox review** to keep the selected chats, router and
duration. Enter the passphrase again and confirm only when ready.

In **Phone only** mode, enter the phone passphrase once and choose how
to reopen the link. All choices work offline.

In Android Test `318d98490ccd`, the **Saved link** screen groups the
actions below the passphrase. Press Enter to list contacts with
messages hidden. After an incorrect passphrase, enter it again and
choose what to read. Enter still opens only the contact list.

| What you want to see | Choose |
|---|---|
| Contacts without any message text | **Reopen saved link** |
| Ready inboxes to check when online | [Review inboxes for new texts](#review-inboxes-at-sign-in) from `9b69f934c1d2` |
| Shared chats to sync when the original device is online | [Review shared history](#update-shared-history) from `a009ae1d8471` |
| The original QR for a pending transfer from your desktop | **Reopen update QR** on newer builds |
| The oldest new text or unseen reply from another device | **Read saved activity** |
| The latest saved page in the last chat you opened here | **Reopen last chat** |
| Drafts and replies awaiting a receipt on this phone | **Review queued replies** from `4f29cac888a4` |
| The oldest unread text from a contact | **Reopen and read new texts** |
| The oldest unseen reply you sent on another linked device | **Reopen and read linked replies** |

**Read saved activity** works with or without an alert. Expand **Choose
which kind of update to read** for the last two shortcuts. These three
choices open a page only if one chat matches. If several do, tap
**Select chat** beside a matching reminder and check the full contact ID.
In Android Test `2cfe5f11883b`, the list shows only matching
chats when several qualify. Compare the full IDs above **Select chat**
if two people have the same name. **Reopen last chat** opens the
directory if the previous chat is gone and other conversations remain.
Choosing from the list leaves reminders unchanged until you read a page.
You can also [filter unread chats](#find-unread-chats) to narrow the list.
In builds after `f9fb7de064ba`, a hint above the passphrase field tells
you what Enter will open. Enter the device passphrase and press Enter
to keep your choice. You can also tap **Read new texts**, **Read linked
replies** or, when both are present, **Read oldest activity**.
Opening a page clears its reminders on this phone, including any
incoming texts on the same page. It sends no read receipt.

**Review queued replies** opens the queue offline if a single chat has
pending replies. If several do, check the full contact ID under **Pending
replies**, choose **View queued replies** and confirm with your phone
passphrase. Finish any pending renewal for that chat first. Reviewing
leaves incoming texts unread. [Sending or retrying](#write-a-reply-while-disconnected)
needs a separate confirmation.

In development builds, open **Find a saved conversation**, check the
full contact ID and tap **Search this chat**. From an open saved copy,
expand **Search messages in this chat** instead. Enter a phrase and your
phone passphrase, then tap **Search saved messages**. The phone searches
offline and shows the newest matches first. Unread reminders and the
last chat you opened stay unchanged.

With the keyboard dismissed, Android Back clears the phrase and results
and returns to the reader. Press Back again or tap **Back to conversations**
to return to the filtered list. If you pasted an encrypted update, import
it or clear the field before leaving the reader.

In development builds, **Continue in this chat** below a saved page
shows how many new texts and unseen linked replies remain. Tap it to
return to the passphrase field. **Select next unread chat** clears the
page and selects the next contact with either kind of update. Check
the full ID and enter the phone passphrase. When the Enter hint appears,
press Enter to open the oldest update or tap a button to choose which
kind to read. If setup is still pending, you can [retry the request
or renew missed setup](../wobbegong-secure/README.md#find-a-saved-conversation)
from the same saved page. Check **Delivery unknown** before sending
the same text again. A missing receipt can mean the text arrived.

In development builds, **Older saved texts** and **Newer saved texts**
also work on conversations built up through the linked inbox alone.
Each page holds up to 50 local texts. Enter the linked passphrase to
change pages. The original desktop can stay off. With an approved inbox,
**Reply from this device** keeps that page visible while you type.
Check the inbox first if you need newer messages.

In development builds, pressing Android Back with the keyboard dismissed
or collapsing **Linked inbox** while writing a reply opens **Leave this
reply?** Choose **Keep writing** or press Back again to keep editing.
**Discard draft** returns to the conversation list. When editing a queued
reply, **Discard changes** leaves the saved reply unchanged.

The same prompt appears when you choose another chat, edit the contact
ID or change the inbox action. **Keep writing** restores the original
recipient. **Discard draft** continues to your selection with the reply,
passphrase and consent cleared. If that chat is no longer available, the
draft stays with its original recipient. Review the full ID before writing
to another contact.

For an eligible new reply, **Queue for next check…** prepares the queue
form. Check the contact and router, enter the phone passphrase, give
fresh consent and tap **Queue reply**. Wait for confirmation before
switching apps or locking the phone. Unsaved drafts can disappear when
the app leaves the foreground.

In development builds, tap **Browse saved pages** after checking a
single inbox with more than 50 saved texts. The latest page stays
visible. Enter the device passphrase and tap **Older saved texts** to
go back one page without another network check.

Refreshing one contact preserves the other copies. For longer gaps,
[catch up on one full conversation](../wobbegong-secure/README.md#catch-up-on-a-full-conversation).
For manual transfers the original account approves each page. Use
**Continue catch-up** to resume after closing the app.

### Resume sharing after adding or removing another device

If the original device flags an earlier device list or a linked device
pauses replies after an update, keep the existing vault on each device.

1. On the linked device, reopen the saved link and open **Update devices
   or read a conversation**. Enter its passphrase and choose **Request
   an update**. Give the request privately to the original device.
2. On the original Android phone or desktop, choose **Manage device…**
   beside the linked device. Compare the full device ID and select
   **Prepare device list update**. Leave **Device list only** selected.
   Scan the request on Android or paste it. Enter the original vault
   passphrase and choose **Create encrypted copy**. The copy includes
   no contacts or messages.
3. On the linked device, [scan or paste the update](#scan-an-encrypted-update),
   enter its passphrase and choose **Import update**.
   **Review affected inboxes** brings paused chats to the
   top. You can still use **Receive only**. The update leaves your
   saved texts on the linked device.

   In Android Test `4b79c17a39e1`, you can renew just
   the chats you choose. Search for a name or part of an ID. If two
   or more paused inboxes match in one group, open **Renew paused
   inboxes through original device** or **Renew paused inboxes by
   code**. For a group of three or more, you can also open the picker
   without searching. Check the full IDs, select up to four and tap
   **Review**. Nothing is selected in advance. Check the router and
   duration before confirming. Reply sharing starts off.

   In Android Test `a009ae1d8471`, **Review renewal for 2 paused inboxes**
   appears for two to four eligible shared chats on the same original
   device and router key. The count reflects the selected chats.
   If needed, reopen the link and choose **Review affected inboxes**
   to refresh the list. Check each full ID, choose the router and
   duration, then enter the linked passphrase and confirm. Reply sharing
   defaults to off. Each contact still approves separately. Handle
   queued replies and pending renewals individually.

   In Android Test `8403063d7633`, chats set
   up for new messages only can also appear together. Choose **Review
   private renewal for 2 paused inboxes** for two to four affected
   chats on the same router. Compare the full IDs even if you never
   copied the contact names. Check the router and duration. To share
   copies of replies again, verify the updated device list and tap
   **Request sharing again** for the chosen duration. Re-enter the
   passphrase and confirm. Show each [private renewal code](#scan-a-private-renewal-request)
   to your original device. Each contact must accept separately.
4. If a chat has queued replies, choose **View queued replies**. For a
   reply marked **Awaiting receipt**, select **Check for receipt ·
   Receive only**. Verify the contact and router, enter your passphrase
   and confirm. If the receipt arrives, reopen the queue. The confirmed
   reply should be gone and later drafts should still say **Unsent**.
   If it stays unconfirmed, [check shared history before retrying](../wobbegong-secure/README.md#queue-a-reply).
5. [Renew each affected inbox](../wobbegong-secure/README.md#resume-replies-after-a-device-list-change).
   For an unsent draft, select **Renew and keep unsent replies** in
   the queue and finish renewal on this phone before the old deadline.
   Use **Receive only** to check setup without releasing the draft.
   When ready, review the queue again and confirm the send.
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

### Prepare the camera before sign-in

Android Test `b5b0aa81d416` offers **Set up QR scanning** on
phones with a camera when the app still needs camera permission.
Android Test `b5b3991be409` asks the first time you tap **Scan**.

1. On the new phone, open **Link device** or **Saved link**. On an
   original Android phone, start at **Existing vault**.
2. Leave the passphrase fields empty. Tap **Set up QR scanning** and
   respond to Android’s camera prompt. This step opens no scanner and
   sends no device request.
3. If Android closed the form, select it again. Enter your passphrase
   and choose **Scan** when you reach the code you want to read.

If you deny access, you can still enter codes by hand. To try again,
return to the blank sign-in screen and choose **Set up QR scanning**.
If Android no longer asks, open the app’s permissions in Android
Settings and check **Camera**. Granting permission during a scan can
lock the app. Unlock it and tap **Scan** again to start the camera.
Always compare the device and account IDs on the two live screens.

### Approve a new device from an Android phone

Use this flow when the original account is on the phone. The scan
buttons are available in Android Test APK `830703088d91`. Keep both
devices in front of you. Use disposable profiles for this preview.

1. On the new device, choose **Link device** or **Use an existing account
   on this device**. Set a separate passphrase and choose **Create device
   request**. Leave the request QR visible.
2. On the original phone, [prepare the camera](#prepare-the-camera-before-sign-in)
   if offered, unlock the account and open **Account and Vault
   → Approve a device or revoke a link**. Tap **Scan device request**.
   If the permission prompt locks the app, unlock it and start the scan again.
3. On the new device, open **Show device ID separately**. On the original
   phone, tap **Scan device ID separately**. Compare all eight groups
   against the new device’s live screen. Stop if any group differs.
   Confirm the comparison, enter the original passphrase and tap
   **Approve my device**.
4. On the new device, enter or scan the approval and verify the full
   account ID separately using **Show account ID** on the original phone.
   Choose **Confirm account link** or **Confirm and request a one-time copy**.
   For ongoing sync, use **Request ongoing history sync** and follow
   [Share chats from Android](#share-chats-from-android).
5. For a copy, tap **Choose what to copy to this device** on the original
   phone. Check the selected device ID and choose what to share. Tap
   **Scan update request** to read the new device’s request. Review the
   selection again, enter the original passphrase and tap **Create encrypted
   copy**. Import the encrypted copy on the new device before the request expires.

**If the approval QR disappears**, leave the request on the new device.
On Android Test `b5b0aa81d416` or later,
unlock the original phone and reopen **Approve a device or revoke a link**.
If you see **Find a device**, [scan the separate device ID](#find-a-device-on-the-original-phone)
to locate the existing approval. This leaves the approval form blank.
Tap **Manage device…** or **Name or revoke…** beside the device, then
choose **Show approval again**. Compare all eight
groups with **Show device ID separately** on the new device. If they match,
confirm the comparison, enter the original vault passphrase and tap
**Show approval QR code**. Continue at step 4, including the account ID check.

This works only during the original 15-minute request window and grants
no new access. If the option is gone, check whether the new device finished
linking. If its request expired, reopen its saved link. A renewed request
has a new device ID. Continue at step 2 with that request and compare the
new ID. Expiry does not revoke the old approval. If you can identify an
unused approval, [revoke it on the original phone](#review-or-revoke-access-on-the-original-android-phone).

**Scan update request** also accepts a single conversation’s catch-up
request. Sharing a page of full history requires a separate confirmation.
These manual transfers grant no live inbox or ongoing sync access.

### Approve a linked inbox from an Android phone

Use Wobbegong Test or Wobbegong Lab with disposable accounts and non-sensitive
texts. The original vault and its recovery keys stay on the phone. Give
the linked device its own passphrase. Keep both device clocks accurate.
If a new request arrives ahead of the phone’s clock, wait until the
clocks agree and check that the request is still within its 15-minute
window before submitting it.

For a direct connection, [set up the original account in Wobbegong Lab](#connect-an-original-android-account-to-the-lab-router).
Skip the loopback instructions below and keep the private router connected.

For a forwarded connection, [install the standard APK](#install-on-a-disposable-test-device)
and create your account on Android. Keep the Linux
[test router](../wobbegong-secure/README.md#test-linked-texts-through-one-router)
running and [map its loopback port with ADB reverse](#check-a-linked-inbox-with-the-desktop-off).
Follow only the port mapping instructions there. The original phone
uses **Router only**. A phone linked to a desktop uses **Phone only**.

Open [two Linux profiles](../wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app)
with the same router. Create a separate test account in the first
profile to act as your contact. Leave the second profile at its welcome
screen for your linked device.

- In the standard APK, open **Chats → NET**, choose **Router only** and tap
  **Save for next launch**. Restart the app and unlock it. Return to
  **NET → Connect another router**. Paste the complete
  `127.0.0.1:port#key` invitation or choose **Scan router QR code**
  where available. Check the address and key and tap **Connect**.
  Keep that router connected during approval and catch-up.
- From **Chats → Accept invite**, accept the Linux contact’s invitation.
  Compare all 60 safety digits independently and verify the conversation
  on both sides. Send a text from the phone and wait for **Delivered**
  or **Read**. Have the contact reply. These messages should stay off
  the linked device unless you choose to share earlier history.
- In the second Linux profile, open **Use an existing account on this
  device** and choose **Create device request**. [Approve it on the
  phone](#approve-a-new-device-from-an-android-phone). To include earlier
  texts, follow [Share chats from Android](#share-chats-from-android)
  below. To keep earlier texts private, choose **Confirm account link**
  on Linux and continue with the private inbox request.

1. On the linked device, choose **Request a linked inbox**. Enter the
   contact’s full account ID, select a test router and choose how long
   access should last. Open **Show 4 QR codes for inbox request** and
   keep the screen private. Leave the request open until the phone
   has scanned it.
2. Unlock the original phone in **Router only** mode. Ask the contact
   to stay connected and unlocked. Choose one of these paths.
   - In builds after `a064c2511884`, if you just copied contacts
     without texts, keep **Show router QR code** open. After the
     linked device imports the copy, select the requested contact
     if prompted. Tap **Use private inbox request** under that QR.
     Verify the contact, device and router it fills in.
   - In Android Test `3f253387995d`, if the copy is
     closed, open **Account and Vault → Approve a device or revoke a
     link → Manage device…**. Check the device ID and expand **Use a
     private inbox code**. Select the contact on the linked screen.
     With more than four contacts, search by name or ID. Compare the
     full ID and tap **Review private request**. Choose the router again.
   - Otherwise, open the verified chat and choose **Inspector →
     Security → My devices**. Confirm the local review. Beside the
     matching full device ID, tap **Use private inbox request**. This
     fills both IDs for an active device with no recorded unexpired
     inbox approval. It grants no access.
   - If the shortcut is missing, open **Account and Vault → Approve a
     device or revoke a link → Approve a linked inbox, accept one or
     review access · Preview**. Choose **Approve and send to contact**,
     select the verified contact and the approved device, then compare
     its full ID with the linked screen.
   If the router field is empty, use **Choose a saved, connected
   router**. Compare the full key with the linked device in every case.
3. Match the duration and the choice about sharing linked replies. Tap
   **Scan inbox request** on the original phone. On the linked device,
   choose **Play parts automatically**. Keep the whole square in view
   until the phone has all four parts. You can also transfer the entire
   request privately and paste it, including when using an older build.
   Scanning fills only the request. Review the contact, full device ID,
   router, duration and reply sharing again. Enter the original vault
   passphrase, confirm consent and tap
   **Approve and send to contact**. The contact receives an encrypted
   approval to review. No history grant is needed. **Delivery unconfirmed**
   means the app sent the approval but has no proof of acceptance.

   In Android Test `a6f36d3a06a1`, if the contact
   sees no request, keep the result open and tap **Review approval again**.
   This clears the displayed approval code and puts the same encrypted
   request back in the form. Check the IDs, connected router, duration and
   reply sharing again. Enter the passphrase and confirm to resend. The
   original 15-minute deadline still applies. Closing the result or changing
   the selection removes this shortcut. If the contact already accepted,
   check the linked inbox for setup or confirmation instead.

   In Lab `131484b2687d`, if you have already closed the result or moved
   to another chat, open **Manage device… → Review inbox approvals** on
   the original phone. Confirm the local review and open **Contact missed
   an approval**. Choose the chat, compare the full contact ID and tap
   **Reopen approval form**. Select the matching router, duration and
   reply sharing again. Scan or paste the same request from the linked
   phone and confirm separately. The vault checks that it already approved
   that exact request. Only chats still inside the original 15-minute
   window appear in this picker, even when access lasts a day. If the
   window has closed and the contact never accepted, start a fresh request
   on the linked phone.

4. If you have another request for this same device and router, finish
   sharing the current approval first. Below it, choose the next verified
   contact and compare their full ID. **Review another request** clears
   the previous code and keeps the device and connected router. Repeat
   step 3 with the new request, including the duration and reply sharing.
   If the shortcut is missing, start from **My devices** for that chat.
5. Within 15 minutes of the request, have the contact choose **Review
   received requests** on Linux or [accept on Android](#accept-a-contacts-linked-device-on-android).
   They must verify the same details and agree separately. Keep their
   client connected and unlocked. Check the inbox within one minute
   of acceptance on [Linux](../wobbegong-secure/README.md#set-up-the-linked-inbox-in-the-linux-app)
   or [Android](#resume-a-private-inbox). If the linked phone restarted,
   leave **Show router QR code** open on the original while it scans.

If delivery fails, give the displayed approval privately to the contact.
If their clock was behind when the request arrived, let it reach the
issue time first. The phone rejects future requests on arrival. Check
that the original 15-minute window is still open before retrying.
For a code without sending, choose **Approve my linked inbox** in step 2.
In **Phone only** mode this requires entering the test router and key
manually. In either case, compare the full device ID and options with
the contact and have them choose **Accept a contact’s inbox**.

If a scan stops, keep the same request open and scan all parts again.
Avoid combining codes from different requests. A request expires after
15 minutes. If it expires, create a fresh one. For a renewal, use the
separate [renewal steps](#renew-or-retry-delivery-as-the-android-contact).

Each approval covers one contact and one device. To check the link,
close the phone app and keep the router and both Linux profiles running.
Have the contact send a new text. In the linked profile, choose
**Receive only**, then **Send from this device** to reply. Reopen and
unlock the phone. The new text and reply should appear once each. Only
the reply should say **Sent from a linked device**. Send another text
from the phone and check for **Delivered** or **Read**.

If a text stays at **Forwarding attempted**, check the saved router on
both sides and the ADB mapping if using the standard APK. Keep the
original conversation open while the app retries. Only **Delivered**
or **Read** confirms receipt by the contact. Older test builds could
lose a write on ADB reverse
when the phone closed its sending side before the router replied.

### Share chats from Android

Use this optional path when the original account is on Android and you
want your linked device to have earlier texts. Start with the verified
chat, approved device and saved **Router only** connection
[described above](#approve-a-linked-inbox-from-an-android-phone).
Keep the phone unlocked and connected for sync and request delivery.

1. On the linked Linux device, open **Request ongoing history sync**.
   Choose **Confirm and request sync for one chat** or **Confirm and
   request sync for 2–4 chats**. For an existing link, open **Catch up
   on a full conversation**, enter the linked device’s passphrase and
   choose **Request full text history** or **Request several shared
   chats**. Keep the request QR code open.
2. After the linked device confirms the link, tap **Review sync for this
   device** on the original phone. For an existing link, open **Account
   and Vault → Approve a device or revoke a link → Manage device… →
   Review shared chats**. Compare the full device ID, enter your vault
   passphrase and confirm the local review. Choose a verified contact
   under **Share a chat with this device**, check the contact ID and tap
   **Set up sharing**. You can also start from a verified chat under
   **Inspector → Security → Shared history**.
3. Select the saved, connected router and verify its key. For a group
   request, select one to three more verified chats under **Share more
   conversations**. Choose only chats you have yet to share with this
   device. The phone decides which chats to include.
4. Tap **Scan history sync request** or paste the request privately.
   Scanning fills the form. Check every selected chat, the full device
   ID and the router again. Enter your passphrase and confirm **Share
   history updates** to allow sync of eligible earlier and future texts,
   edits, deletions and your device list.
5. Give the single encrypted copy privately to the linked device. Choose
   **Import update** there within 15 minutes of the history request.
   Use **Sync shared history** to catch up while the phone is online.
6. To receive new texts while the phone is off, choose **Set up this
   inbox → Send new inbox request** on the linked device. Confirm the
   router and duration. This request travels through the shared route.
7. Once the linked device has imported the copy and sent its requests,
   tap **Review inbox requests for this device** below the encrypted
   copy on Android. This clears the copy and keeps the device ID and
   router for review. Follow the [inbox review steps](#review-inbox-requests-by-device-on-android).

To stop sync for one chat, open **Shared history** in that chat on
the phone. Confirm the review, check the device ID and choose
**Review withdrawal → Stop sharing history**. Other chats, previously
saved copies and any separate inbox
approval stay intact. To remove the device entirely,
[revoke its link](#review-or-revoke-access-on-the-original-android-phone).

### Review inbox requests by device on Android

Use **Router only** mode on the original phone. This review shows
requests from your own linked device across the chats you shared with
it on one saved, connected test router. To review an approval sent by
a contact, use [the contact flow](#accept-a-contacts-linked-device-on-android).

1. If you closed the encrypted copy, open **Account and Vault → Approve
   a device or revoke a link → Manage device… → Review inbox requests**.
   Choose the same saved router. For just one chat you can also use
   **Inspector → Security → Inbox requests** in that chat.
2. Compare the full device ID and router key with the linked screen.
   Enter your vault passphrase and confirm **Review requests by device**.
   This reads requests already on the phone. A request can still appear
   after you have forwarded it. Check **Review inbox approvals** if unsure.
3. Find the contact ID you intended to approve and tap **Review this
   device**. Match the requested duration and reply sharing choice.
   Enter your passphrase again and confirm **Approve and send new inbox**
   or **Approve and send renewal**. Each contact decides whether to accept.
4. Use **Review remaining requests** to consider the other chats one at a
   time. Leaving the list approves nothing else. Each contact must accept
   within 15 minutes of the request. Check the linked inbox or fetch the
   renewal confirmation within one minute of acceptance.

If the request uses an earlier device list, tap **Prepare device list
update** instead. [Update the linked device](#resume-sharing-after-adding-or-removing-another-device)
and request a fresh approval. The old request cannot grant access.

### Accept a contact’s linked device on Android

Use this when your contact adds a device to their account and wants to
receive your new texts there. You keep your own account and vault on
your phone. Use a disposable verified chat without a deletion timer.

1. In **Chats → NET**, select **Router only**, save and restart if needed.
   Connect to the same [lab router](#connect-an-original-android-account-to-the-lab-router)
   or [forwarded test router](#check-a-linked-inbox-with-the-desktop-off)
   as the linked device. Keep the phone unlocked. **Phone only** lets
   you review earlier decisions but cannot start delivery for a contact.
2. Have the contact approve and send the request. In their verified
   chat, open **Inspector → Security → Inbox requests**. Select the
   saved, connected router, enter your vault passphrase and confirm
   **Review received requests**. This review starts no delivery.
3. Check the contact and full linked device ID independently. Choose
   **Review this device**. Match the requested duration and reply
   sharing choice. The request must be less than 15 minutes old.
4. Enter your passphrase again, confirm consent and tap **Accept received
   inbox**. Ask the linked device to check within one minute
   or send a new plain text. Older messages stay out of this inbox.
   Keep your app open and connected while exchanging texts.

If no request appears, ask the contact for their encrypted approval.
In the same menu choose **Accept a contact’s inbox**. Select the chat,
enter their full linked device ID, choose the saved router and match
the duration and reply sharing option. Paste the approval or
[scan it from their original device](#scan-an-inbox-approval). Check
the details again, enter your own passphrase and confirm.

To review what you send, open the conversation and choose **Inspector →
Security → Their delivery devices**. Enter your passphrase and confirm.
To end delivery to one device, tap **Review stop**, compare its ID, then
enter your passphrase and confirm **Stop delivery to this device**.
This discards queued copies for that inbox. Texts already sent may still
arrive. The regular chat and other devices keep working. If a stop code
appears, give it privately to your contact for **Apply stop notice** on
that device. A nearby linked phone can [scan the notice](#scan-a-stop-notice)
on matching development builds. A new approval must wait until the
displayed deadline.

#### Scan a stop notice

In Android Test `67552d1f647a` and the matching Linux client, the affected
linked phone can close one inbox offline. The contact has already stopped
sending to this device. Applying the notice updates the phone’s own copy.

1. On the contact’s phone or desktop, keep the stop result open. Expand
   the QR for **stop notice**. If it has several parts, choose **Play
   parts automatically**. Keep the codes private.
2. On the affected phone in **Phone only** mode, reopen the saved link.
   Choose the contact in **Linked inbox · Preview** and tap **Apply stop
   notice**. Resolve pending renewals and review any unsent drafts first.
3. Leave the notice field empty and tap **Scan stop notice**. Scan the
   contact’s screen. Check the chat again, enter the phone’s passphrase
   and confirm. The phone verifies the notice before closing that inbox.
   Saved messages, shared history and other inboxes remain available.

#### Scan an inbox approval

Use this when the verified contact is with you and their approval
did not arrive through the router. Both apps need the inbox approval
QR feature. Use Android Test `a6f36d3a06a1` and matching Linux builds. Android Test
`6f60e9a59602` still needs the text code. Discard test build
`562ffea357a1`, which could keep prior consent after a scan.

1. On the contact’s Android phone, choose **Accept a contact’s inbox**
   for initial setup or **Accept and send confirmation** for
   [renewal](#renew-or-retry-delivery-as-the-android-contact).
   Select the verified chat.
2. For initial setup, leave the device ID and approval fields empty.
   On the linked device, reopen **Saved link → Show device ID separately**.
   On the contact’s phone, tap **Scan linked device ID** and scan the
   linked screen. This fills only the ID. For renewal, use the existing ID.
3. Compare all eight groups of the device ID, the saved router key,
   duration and reply sharing choice. On the original phone or Linux
   desktop, open **Show 4 QR codes for inbox approval** on the approval
   result and choose **Play parts automatically**. Keep the codes private.
4. On the contact’s phone, leave the approval field empty and tap
   **Scan inbox approval**. Keep the whole square in view until all
   four parts arrive. Scanning clears the passphrase and prior consent.
   Check the details again, enter your passphrase and confirm.
   If the selection changes, start the scan again. The original
   15-minute window still applies.

The linked device’s request QR goes to the original device. Only the
original device’s approval QR goes to the contact. Delivery still
needs the pinned test router.

### Renew or retry delivery as the Android contact

**To extend access**, ask the linked device to collect any pending texts
before it requests a renewal. The owner approves that request on their
original device. Accept
within 15 minutes of the request. Keep **Router only** active and stay
connected to the saved test router.

For a routed renewal, open **Inspector → Security → Inbox requests**.
Review the renewal as above, select the matching duration and sharing
option, then confirm **Accept received renewal**. Ask the linked device
to choose **Check for confirmation** within one minute.

If the owner gave you an encrypted approval privately, follow these steps.

1. In the verified conversation, open **Inspector → Security → Their
   delivery devices**. Confirm the review with your vault passphrase.
2. Compare the full device ID. Tap **Review renewal** beside that device.
   Confirm the selected contact, choose the matching router, duration
   and reply sharing option, then [scan](#scan-an-inbox-approval) or
   paste the new approval.
3. Enter your passphrase, confirm consent and tap **Accept and send
   confirmation**. Ask the linked device to choose **Check for
   confirmation** within one minute. Keep your app unlocked.

For a private handoff instead, choose **Accept an inbox renewal** in the
account’s linked inbox menu. Give the resulting code privately to the
linked device for **Finish renewal**. The same fallback is available
after **Accept and send confirmation** or **Accept received renewal**.
Nearby devices on matching development builds can
[use the confirmation QR](#scan-a-renewal-confirmation).

**If the device is still waiting**, keep the acceptance result open.
Android Test `c73a04a08c10` shows when the
current delivery window ends, if one is active. Ask the linked phone
to choose **Receive only** for setup or **Check for confirmation** for
a routed renewal before that time. Keep your app unlocked and connected.

When the window ends, check with the person using the linked device.
If they still need help, tap **Check for missed setup** or **Check for
missed confirmation**. This clears any private confirmation code on
screen. Compare the full device ID and router key, enter your passphrase
and confirm the check. If a matching retry appears, tap **Review retry**,
verify the details and confirm again to resend. Ask the linked phone
to check within one minute. The deadline reminder never resends anything.

If you already closed the result or use an earlier APK, open the
verified chat. Choose **Inspector → Security → Their delivery devices**
and confirm the local review. Check which phone
is still waiting. A missing receipt alone does not prove delivery failed.
Beside the matching device, choose **Review setup retry** or **Review
confirmation retry**. Compare the full device ID and select the original
saved router. Enter your passphrase and confirm. Keep the app unlocked
and connected. Ask the linked phone to [wait for setup](#wait-for-inbox-setup)
or choose **Check for confirmation** within one minute.

On earlier builds, open **Account and Vault → Approve a device or revoke a
link → Approve a linked inbox, accept one or review access · Preview**.
Choose **Review received requests**, select the verified contact and original
router, enter your passphrase and confirm the review. Compare both IDs
before choosing **Review retry**. Confirm again to resend the indicated
signal. Ask the linked device to check now. A retry never extends access.
If you already sent a new text, the device can receive it in place of
the initial setup signal. A renewal still needs its confirmation.

#### Scan a renewal confirmation

Use Android Test `67552d1f647a` and the matching Linux client. Android
Test `a6f36d3a06a1` needs the text code. The original device can stay off
once it has approved the renewal.

1. On the contact’s phone or desktop, keep the acceptance result open.
   Expand the QR for **renewal confirmation**. If there are several
   parts, choose **Play parts automatically**. Keep the codes private.
2. On the linked phone in **Phone only** mode, open **Finish renewal**
   for the pending chat. Compare the contact ID and select the same
   router. You can scan its invitation first or use a saved match.
   Check the full address and public key.
3. Leave the confirmation field empty and tap **Scan renewal confirmation**.
   Scan the contact’s screen. The request and the original device’s
   approval belong to earlier steps. If the chat or router changes,
   start the scan again.
4. Check the selected chat and router again. To collect setup and new
   messages now, select **Receive setup and new texts after renewal**.
   Enter the linked phone’s passphrase, confirm consent and tap **Finish
   renewal** before the displayed deadline. Scanning alone changes no
   access. Queued replies stay on the phone.

### Find a device on the original phone

In Android Test `d55732540a10`, open **Account and Vault →
Approve a device or revoke a link → Find a device**. Search by private
name or enter an eight-digit group from the device ID. For an expired
request, use a group from **Check the expired device ID**.

For a current ID, open **Show device ID separately** on the other
device. On the original phone, tap **Scan ID to find a device**.
The scan searches saved approvals and recent revocations on this
phone. It cannot approve a request or change access. Compare all
eight groups before selecting a result. If several names match, use
**Show all devices** to clear the search before scanning.

Choose **Manage device…** to review access or **Show approval again**
inside device management to recover a code before the original deadline.
Close **Find a device** to approve a new request.

### Review or revoke access on the original Android phone

Unlock the original vault in **Phone only** or **Router only** mode.
Choose either view, check the selected ID, enter the vault passphrase
and confirm the review.

- **By device** — In **Account and Vault → Approve a device or revoke
  a link**, choose **Manage device…** beside the device you want to check.
  Choose **Review shared chats** to see which conversations it can sync.
  **Sync requested** means the phone saw a request. It cannot tell you
  whether the other device saved the update. To stop one chat, compare
  the contact ID and choose **Review withdrawal**. Enter your passphrase
  and confirm **Stop sharing history**. To check separate inbox deadlines,
  use **Manage device… → Review inbox approvals**. In Android Test
  `464285be7c71`, open **Set up more chats** below the results
  to see verified chats with no current approval recorded for this
  active device. Choose up to four and tap **Review**. Check the full
  IDs and confirm again with your vault passphrase before showing the
  QR code. The code grants no access. Each chat still needs a separate
  request, approval and acceptance. For chats already approved, you can
  [show a new search QR](#find-approved-chats-again) in Android Test `12e311486bd3`.
- **By chat** — Open a verified conversation, then choose **Inspector →
  Security → Linked devices · Preview → My devices**. Check each device’s
  history access, inbox deadline and permission to share linked replies.

Both reviews read the phone’s records without connecting to a router.
You can see your decision even before the contact accepts. Only the
contact can confirm whether they still send to the device.

If the only recorded approval for sharing replies uses an earlier
device list, either review lets you [prepare a device list update](#resume-sharing-after-adding-or-removing-another-device)
for an active device. You still need a fresh request from that device.

To end the link, return to **Manage device…**, compare the full device
ID, enter your passphrase and tap **Revoke permanently**. Keep the phone
unlocked and connected to the approved router. Under **Recently revoked**,
tap **Refresh notice status** to check for outstanding contacts. A
contact may continue sending until it receives the notice or access
expires. Blocking or removing a contact can also clear its pending
notice. Revoking access cannot erase messages already saved on the device.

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

For a private inbox without shared history, choose **Request a linked
inbox** and select one saved contact or enter the full account ID.
With the router field empty, choose **Use lab router** or **Scan router
QR code** on builds that offer these controls. Standard builds accept
a loopback invitation. Lab also accepts its exact private address and
public key. Compare them on both devices and confirm the duration.
The app clears previous consent and the passphrase. Confirming creates
a private request that still needs approval on the original device.

For shared history, use the router displayed with the encrypted copy.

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
to four inboxes on that router first. Compare the address and public
key with the approved inbox router, which may differ from the history
router. Changing the selection while the camera is open cancels the scan.

In Android Test `21c48a5416ac`, you can start with **Write
a message**, type a draft, then tap **Scan router QR code** with the
address empty. Keep the chat and draft unchanged during the scan.
Compare the key, check the recipient and confirm again. To save the
draft offline, choose **Queue for next check**. The scanned address
clears. In older builds, scan before typing.

In Android Lab `35d171108ab9`, you can also tap **Use lab
router** after typing a new reply with the address blank. Check the
contact ID and the built-in router key. Your draft stays in the editor.
If you already chose **Queue for next check**, it stays selected.
To look for an incoming text first, choose **Check for new messages**
and confirm **Receive only**. Sending or saving the draft requires
separate confirmation. On older Lab builds, select the router first.

In development builds, **Send renewal request** and **Check for
confirmation** also accept a router QR code. Select the chats first.
In Wobbegong Lab, you can tap **Use lab router** instead. Review the
address and key, then enter your passphrase and confirm again. A new
request keeps your selected duration. A retry uses the original duration.
You can still check a pending confirmation after the old inbox expires,
until the request itself expires. Choose any optional follow-up, such as
receiving new texts, after selecting the router.

On a linked phone, Android Test uses a loopback invitation
(`127.0.0.1`). For a desktop router, set up
[ADB forwarding](#check-a-linked-inbox-with-the-desktop-off) first.
Android Lab also accepts its exact private IP address, port and public
key. In Android Test `7038ead7b4ae` and corresponding Lab source, scanning
or pasting an unsupported private address shows advice beside the
router field. Your chat and draft stay
open. Clear a pasted address, then scan the correct invitation or tap
**Use lab router** in Lab. Compare the full key and confirm again.

### Scan an encrypted update

On matching development builds, a linked phone can scan a device list,
contact names or a conversation update up to 16 KiB after encryption.
This also works for the first copy when setting up shared history.

1. On the phone, request the update and give the request privately to
   your desktop. Leave that request active. A new one replaces it.
   If Android locks the app, enter your phone passphrase and tap
   **Reopen update QR** on newer builds. This shows the same request
   without opening messages. For a continuation, check the full contact ID.
   On earlier builds, reopen the saved link, open **Update devices or read
   a conversation**, enter the phone passphrase again and choose **Reopen
   pending request**. If the desktop already has the encrypted copy, skip
   to step 3. The original 15-minute deadline still applies.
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

If this is your first sync, [share the chats from the original
device](../wobbegong-secure/README.md#set-up-shared-history-in-the-app)
and import the encrypted copy first. For five chats, you can request
three, import them, then request and import the other two.

1. In Android Test `d5d1a9a622b7`, enter your linked passphrase at
   sign-in and tap **Review shared history**. You can do this offline.
   The phone keeps messages hidden.
2. Open **Choose up to 4 of 5 shared chats** if available. The count
   varies. Search for a name or ID, check each full ID and tap **Review**.
   Each selection uses one original device and one verified router key.
   The same picker is available for first inbox setup after sharing.
   You can also [choose shared chats from search](#update-shared-history-from-search)
   in Android Test `6f81e8d73696`.
3. Bring the original device online and unlock it. Check the router
   on both devices. Enter the phone passphrase again and confirm
   **Sync shared history**. The default summary leaves messages unread
   and drafts queued.
4. Finish any partial transfers first. If you synced two of five chats,
   tap **Review next 3 shared chats** to check the remaining IDs. With
   one left, tap **Review last shared chat**. Check the router and
   confirm each group separately. You can stop at any time. Signing
   out clears the count and keeps the saved chats.

If you [named the chat on this phone](#name-a-chat-on-the-linked-phone),
that name stays visible after sync. Choose **Use original name or ID**
to see the latest name received from the original device.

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
conversation**. In Android Test `3f253387995d`, look for
**Review sync for 2 chats** beside it. The count varies up to four.
After restarting, open the saved link and look under **Shared history**.
The app groups chats shared by the same original device through the
same router key. Review each full contact ID and remove any extras.

If only some of those chats have a saved history address, compare it
with the original device and tap **Use matching history router**.
The address stays blank until you choose it. If addresses disagree,
check the current invitation on the original device. Saving the address
for later checks is optional. Confirm with your linked passphrase.
This checks history without requesting inbox access or sending drafts.

To choose chats manually, open **Linked inbox · Preview →
Sync shared history**, select a saved contact marked **shared history**
and choose up to three others under **Sync other shared chats**. Verify
the contacts and pinned router, then confirm with the linked
passphrase. Standard builds use the ADB mapping below. This works without approving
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
On the GrapheneOS 17 x86-64 emulator, Android Test `3f253387995d`
opened the two-chat review after import and synced both chats after a
restart. After forgetting one address, the phone left the group address
blank. **Use matching history router** selected the other saved address
and cleared the previous passphrase and consent.

If the desktop [revokes this phone](../wobbegong-secure/README.md#revoke-a-device-link)
while history is shared, a successful sync of that chat can deliver the
signed notice. The phone locks the whole link and closes its chats. To
clear locked copies, reopen the link and scan or paste the notice from
the desktop. A phone that stays offline or never syncs may keep showing
its saved chats. Stopping a single share leaves the link in place.

If you lose the phone, revoke its device ID on the original desktop.
Under **Recently revoked**, expand **Review pending contacts** for that
device. Check each full contact ID before privately sharing a signed notice.
Leave the desktop unlocked on the approved router and use **Refresh notice
status** to check again. An empty list does not prove that the lost phone
has locked or that its saved messages have been erased.

### Check a linked inbox with the desktop off

This development preview is for a **disposable linked phone in Phone only
mode**. It checks up to four approved conversations through the same
pinned test router. Each inbox check opens a tunnel for up to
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
   use the device serial from [installation](#install-on-a-disposable-test-device).

   ```sh
   adb -s "$ANDROID_SERIAL" reverse --no-rebind tcp:19410 tcp:19410
   adb -s "$ANDROID_SERIAL" reverse --list
   ```

   Check that the list shows both ports. Keep ADB connected. If the
   mapping already exists, check who owns it before making changes.
   Standard builds reject LAN addresses and hostnames.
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
   the phone fills in the router for review. If only some chats have
   it saved, newer builds offer **Use matching history router** when
   the chats share a desktop and router key and the saved addresses
   agree. Compare the full address and key before tapping. Enter the
   phone passphrase and confirm after choosing the router.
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
   With either day option, a new or renewed Android inbox lets Bob
   send up to four ordinary texts per chat before this phone confirms
   receipt. The next group waits for all outstanding receipts. A
   15-minute preview allows one outstanding text. Existing approvals
   and retries keep their original limits. Update all three clients
   before requesting a day, since older versions can reject the request.
   On Wobbegong Test, open **Receive only** to collect the texts over
   the loopback test router. Only Lab can schedule locked inbox checks.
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
   **Queue reply** to save the first text without connecting. In Android
   Test `e3348d1b5982` you can leave the router blank for an established
   inbox with time remaining. Keep the phone in **Phone only** mode.
   On builds from `752310bdddf5`, the first queued
   text remains editable until a check connects. Confirm an inbox check
   before access ends to send it. In newer development builds the open
   link shows **Review expiring drafts** during the final five minutes.
   Check the full contact ID and deadline. If renewal is already pending,
   choose **Review renewal confirmation** and finish before the old
   deadline. Neither shortcut sends anything. There is no background
   warning. Send or remove drafts before switching to an older build.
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
   with **View queued replies**, confirm with your phone passphrase to
   read the queue without connecting. Older builds also require the
   approved router address for this step. **Review removal**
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
   For example, **One reply confirmed** and **Reply pending** can appear
   together if the contact received your first reply while you had a
   second draft waiting. **View queued replies** shows what remains.
   The check sends no drafts or retries. The access deadline still applies.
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
6. Remove only the mapping you created. For the example above, run
   `adb -s "$ANDROID_SERIAL" reverse --remove tcp:19410` on the same host.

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
When replying beside a saved page, **Use saved router** keeps the page
and draft together for that contact. In newer builds, switching contacts
asks before discarding an unsaved reply. **Keep writing** stays in the
original conversation.
Review pending replies separately.

In Android Lab builds from this source, you can also start from a
chat without saving an address. When the vault confirms the built-in
router for that inbox, **Write a message**, **Reply from this device**
and **Wait for texts** fill the address and key for that chat. Compare
them and the contact ID before confirming. Choosing **Queue for next
check** clears the suggested address and keeps the draft local. If you
switch back to sending, check the router again and confirm with a fresh
passphrase. **Check for new messages** lets you receive while writing
without sending the draft.

To [write offline](#write-a-reply-while-disconnected), choose **Queue for next check**
and leave the router blank. Check the contact and access deadline,
enter your phone passphrase and confirm **Queue reply**. You can also
review, edit, remove or add unsent drafts without an address. Each
change requires fresh confirmation. Drafts expire with inbox access.
**Check inbox** can send queued replies. Choose **Receive only** to
leave them queued.

To review a draft after restart, select its contact and choose **View
queued replies**. If the [saved router shortcut](#write-a-reply-while-disconnected)
is unavailable, enter the approved router before reviewing the queue
to prepare a send or retry. In Wobbegong Lab you can tap **Use
lab router** here. If only the history address is saved, check the ID
and key and tap **Use matching history router**. Enter the phone
passphrase and confirm to read the queue offline. **Edit reply** changes
an unsent draft locally. When you reconnect, choose **Review send**
or **Review retry**. Check the contact, router and replies in order.
If the review offers **Wait for new texts after delivery**, select it
to stay for an answer. Android Test `6b2f407bc577` offers this option
only for a new reply.
Enter the phone passphrase again and confirm the send or retry. If the
queue changed, open it again. With the wait selected, keep the app open
for up to 30 seconds total. Once the contact’s app confirms the last reply,
the phone listens on the same router without sending more drafts.
Unconfirmed replies stay queued.

In Android Lab, a review on the pinned router can also offer **After
confirmed delivery, ask to check this chat while the app is closed**.
Choosing it clears the foreground wait. Once the phone verifies every
reply in the review, Android asks whether to **Close and check** this
chat. A partial delivery or interrupted check leaves scheduling off.
You can still use **Receive only** to look for a late receipt.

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
selects only that chat and its saved or verified Lab router. Review both before you
confirm. Keep the app open for up to 30 seconds. If the shortcut says
**Receive only**, choose it and check the router before selecting the
longer wait. Changing the router clears the wait option.
You can also select contacts manually and tap **Use
saved router** when their addresses and keys match. A saved address
still requires the test mapping. **Forget saved router** clears one contact’s entry.

If any chat lacks a saved address, look under **Saved inboxes** in
**Phone only** mode. From build `c2a203fdf4c2`, **Check inbox** or
**Receive only** can group newly approved chats as soon as each
check succeeds on the same router key. You can stay signed in. For
a renewed inbox, choose to receive during confirmation or check it
afterward.

In Android Test `289913bb4d05`, checking a new inbox can
bring back an earlier group without checking an older chat first.
The saved address and key must match the new check. A saved history
address counts only if the vault matched it to the current inbox.
The phone leaves drafts queued and asks you to choose the address
before receiving the group.

In Android Test `b5b3991be409`, you can also do this without saving an
address. Reopen the link while the new inbox is waiting for setup. If
the vault matches its router key to an active chat, check the new inbox
once. Then review the group under **Saved inboxes** and enter the
address for that check. If the group doesn’t appear, check an earlier
chat on that router or reopen the link to refresh the groups.

Tap **Receive only in 2 chats**. The
number varies by group. If two chats share a verified router
key and you saved the address for just one, you can still check both
together. The address starts blank. Check the contact IDs. If **Use
matching inbox router** appears, compare the address and key shown
below it, then tap the button to use that address for this check.
Changing the selection clears the address. Conflicting saved addresses
stay separate. You can also scan or enter the router once for the group,
or tap **Use lab router** in Wobbegong Lab. Compare the address and
key, enter your phone passphrase and confirm. The check
leaves replies queued. Saving the address is optional. Inboxes awaiting
setup or renewal stay separate.

If more than four chats share a verified router key, you can start
with four under **Receive only**. For example,
if you saved the same address for three of five chats, **Receive only
in 4 chats** includes the two without an address. You can choose the
matching router from the other selected chats. The phone shows how many inboxes it has checked
on this router. A retry counts once, when it finishes.

In Android Test `968220464de0`, you can also start with a
smaller selection in the [sign-in picker](#review-inboxes-at-sign-in).
If you choose the first and fifth inboxes, finish any retries, then tap
**Review next 3 inboxes · Receive only** to review the other three.
The phone keeps drafts queued. In APK `d5d1a9a622b7`, choose the
remaining inboxes yourself after a smaller check.

After a successful check, tap **Review next 4 inboxes · Receive only**. The count varies.
For one remaining chat, tap **Review last inbox · Receive only**. Check
the IDs and router again. Enter the address if it is blank, then enter
your passphrase and confirm. The last chat starts in summary view so
you can leave its messages unread.

If the connection drops, choose **Recheck 1 inbox · Receive only** or
the count shown. Confirm the affected chats again. Once they finish,
the app offers the next group without repeating completed checks.
Changing the selected contacts or closing the link ends this sequence.
Reopen **Saved inboxes** to start again. If the count stops short,
check for an access change or a different saved address. Review those
chats separately.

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
Use the same router for each one. Standard builds share one ADB mapping.
In builds from `3646a34fb0d1`,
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
**Read saved copy** or [start with the oldest update](#read-an-update-from-the-summary).

In development builds, **Recheck 2 inboxes · Receive only** selects
failed checks, interrupted waits and inboxes still waiting for setup. The number
varies. Review the contacts and router and confirm again. This leaves
queued replies on your phone.

If Bob [stops delivery to this phone](../wobbegong-secure/README.md#stop-one-linked-inbox)
and gives Alice a private notice, select Bob in **Linked inbox · Preview**
and choose **Apply stop notice**. [Scan the notice](#scan-a-stop-notice)
or paste the encrypted code and confirm
with the phone’s passphrase. This works offline. Resolve pending renewals
and review unsent drafts first. Once verified, the inbox closes.
Alice can still read saved texts and reply in her other active chats.

On builds with **Renew inbox**, follow the
[renewal steps](../wobbegong-secure/README.md#renew-a-linked-inbox) using
the phone as the linked device. On standard builds, keep the ADB mapping in place until testing
ends. After reopening the link, look under **Saved inboxes**. Tap
**Renew 2 inboxes** to review ready chats with matching inbox and history
router keys. The number varies. In newer development builds, if you
didn’t save the address for every chat, reopen in **Phone only** mode
and look for **Review renewal for 2 chats**. The phone groups up to four
ready chats from the same desktop and router. Check the names, choose
the router once and select a duration. You can leave the address unsaved.

To pick chats yourself, [renew from search](#send-requests-through-the-original-device)
or use **Send renewal request → Renew other inboxes too**.
Select up to four ready chats sharing the same router and duration.
Handle any pending replies separately.

In Android Test `8403063d7633`, check **Linked reply sharing after approval**.
An ordinary duration stops sharing when the new approval takes effect.
If all selected chats already allow sharing, tap **Keep sharing** for the
chosen duration. If sharing paused on every selected chat after a device
change, check the new device list and choose **Request sharing again**
to ask for the same duration with reply copies. Both shortcuts clear
the passphrase and consent. Changing the selection resets the shortcut.
Renew chats separately to keep different sharing settings.

The original desktop must approve each chat,
and each contact must accept. Tap **Review pending confirmations** to
prepare a check of the same group. Review each ID before confirming.
After a restart, reopen the link in **Phone only** mode. In development
builds, **Saved inboxes → Review 2 confirmations** prepares up to four
pending renewals with the same saved inbox address and router key.
If you requested renewals together in a newer development build,
**Requested together** can also appear when you never saved those
addresses or they expired. Check each ID and choose the router once.
The phone remembers the selection until the requests finish or expire.
Opening the review leaves the router blank and sends nothing. If only
one request remains, use its individual confirmation action.
To select chats individually, look under
**Linked inbox · Preview → Pending inbox renewals** and check the full
contact ID. If you see **Router retry unavailable**, choose **Review
private renewal code** for that contact. Check the router and original
duration, enter the device passphrase and confirm to show the code.
This does not send the code or extend the approval deadline.

#### Recover several private renewal codes after a restart

In Android Test `8403063d7633`, you can
recover two to four requests you created together. The original
15-minute approval window must still be open. This also works if
the previous inboxes have expired.

In the next build, after renewing missed private setup, look under
**Finish inbox setup**. If the original device still needs the codes,
tap **Review 2 private renewal codes** beside **Review 2 confirmations**
and continue at step 2. Check the full IDs even if the names match.
If both contacts have accepted, use the confirmation check instead.
When only one chat is eligible, use **Review private renewal code**.
Lab `131484b2687d` uses the longer path below.

1. Reopen **Saved link → Linked inbox · Preview → Pending inbox
   renewals**. Tap **Review 3 private renewal codes**. The number
   reflects the requests still available in that group.
2. Check the full IDs and uncheck any extra chats you already handled.
   To start with a different contact, choose **Review private renewal
   code** beside its ID. The original duration and reply sharing
   choice stay locked.
3. Scan or enter the original router, enter the phone passphrase and
   confirm **Get selected private codes**. Tap **Show private request**
   beside each ID. Show the code privately to your original device.
   Nothing is sent automatically. Recovering a subset leaves the
   other requests available until their original deadlines.

If a request has already been accepted, [check for confirmation](#check-renewal-confirmations-from-search).
Handle renewals with queued replies individually.

#### Scan a private renewal request

Android Test `6f60e9a59602` and the matching Linux client can display
an encrypted renewal request as QR codes. Android Test `26a5aa507675` still needs
the text code on the linked side. The original Android phone uses its
existing inbox request scanner.

1. On the linked device, choose **Renew inbox**. For two to four
   established chats on the same router, reopen **Saved inboxes** and
   tap **Review private renewal for 2 chats**. The number varies.
   Leave out any chat with a pending reply or renewal. Check the IDs,
   router, duration and reply sharing, then confirm. No shared history
   is required. Tap **Show private request** for the first chat.
   For an existing request, use **Review private renewal code**. In
   Android Test `7dbd6bf57fde` and earlier, if you only see **Review
   renewal retry**, select that contact and choose **Renew inbox**
   manually to get the code without resending the request.

   In Android Test `658ed5d0da57`, **Review private renewal code** also appears
   alongside the routed retry. After restarting, you can scan the
   original router QR again even if the old inbox expired. Check the
   ID and unchanged duration, enter your passphrase and confirm **Get
   private renewal code**. The approval deadline stays the same.
2. On the original phone, open **Manage device… → Use a private inbox
   code**. Match the full contact and device IDs, then tap **Review
   private request**. Choose the same router, duration and reply sharing.
3. Tap **Scan inbox request**. On the linked device, expand **Show 4 QR
   codes for inbox renewal** and choose **Play parts automatically**.
   The scan fills only the request. Check the details again before
   [approving on the original phone](#approve-a-linked-inbox-from-an-android-phone).
   The contact must [accept the renewal](#renew-or-retry-delivery-as-the-android-contact).
   If the contact sees no offer, use **Review approval again** on a
   supported build before moving to the next chat.

For several chats, tap **Next contact** and repeat steps 2 and 3 for
each code. The original device can approve them in any order. Tap
**Review pending confirmations** on the linked device to check them
together. Each old inbox stays active until its own confirmation or
expiry. Creating the codes sends nothing.

In Android Test `a6f36d3a06a1`, the linked phone can also
offer **Use matching inbox router** for this review. At least one
selected inbox must have a saved address. All selected inboxes must
have the same verified router key, and saved addresses must agree.
Compare the address and key before tapping the button. Changing the
selection clears the shortcut and consent.

If you restart after creating the codes, look under **Saved inboxes**
for **Review 2 confirmations**. When only one inbox still has a saved
address, the development client keeps the original group together.
Tap **Use matching inbox router** after checking the address and key.
If the old inbox expired, enter the verified address again. Checking
confirmations does not send queued replies.

Android Test `6f60e9a59602` passed both renewals in two profiles on one
GrapheneOS 17 x86-64 emulator with two Linux contacts built from
`1cc77f5` with temporary stage counters. The original profile scanned
four supplied images per request and restarted between approvals.
Both contacts accepted after the original app stopped. The linked
profile confirmed both renewals, received new texts and replied to
each chat. Catch-up and revocation passed. This used ADB reverse.
Physical camera scanning and two independent phones still need testing.

The QR and text code disappear when the original 15-minute approval
window closes. Reopening the request does not restart that window.
If the contact already accepted, check for confirmation.

If the contact chose **Accept received renewal** or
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
choose **Finish renewal** and [scan the contact’s confirmation](#scan-a-renewal-confirmation)
or paste their code before the displayed deadline. If the phone shows
**Ready to send**, choose **Write a message**.
If setup is still pending, **Review renewed inbox** prepares **Check inbox**
for that contact and router. With retained replies, **View queued replies**
opens a local review. **Receive only** keeps them queued and **Check inbox**
can send them. Each action requires a fresh passphrase entry and consent.
Emulator checks covered both ways to finish renewal, **View queued
replies** after a missed confirmation and collecting two confirmations
together. Selecting **Review renewed inbox** for a single chat still
needs a direct Android check.

If access ends while you’re reading a saved chat, newer development
builds keep your place and offer **Request a new inbox** for eligible
chats. You can also start from **Find a saved conversation**. On a
private device, **Set up 2 inboxes** can include up to four eligible
chats from the same desktop and router. Check the IDs, router and duration. Choose
**+ share linked replies** again if you want it. Each chat needs fresh
approval. If a renewal is pending, check for confirmation first. Reopen
the saved link to refresh any expired reply or request reminders.

On builds offering **View queued replies → Renew and keep unsent replies**,
review the texts and confirm renewal before the old inbox expires. Complete
the confirmation on this phone by that same deadline to keep the replies.
Choose **Check inbox** to send them. If a reply is awaiting a receipt,
finish delivery before renewing.

In Android Test `b6b18cbe79cc`, **Review queued replies** at sign-in
can also offer **Renew and keep unsent replies** when this inbox has
a saved router. Check the contact, router and duration. Choose reply
sharing again if you want it. Confirming sends a renewal request or
creates a private code, depending on the sharing route. The drafts stay
on this phone. If the router or access changes, reopen the queue.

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
or [ARM64 lab build](#use-a-private-router-on-an-arm64-test-phone)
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
   and the Android prompt is open, continue to step 3.

   If you are still [waiting for setup](#wait-for-inbox-setup), you
   can request the Android prompt during that wait on newer Lab builds.
   Otherwise, on the saved link sign-in screen, leave the passphrase blank and
   tap **Check notifications, Wi-Fi and battery** if available. In Lab
   `d613666a30cc`, scroll below the sign-in actions to find it.
   Earlier builds call this **Check notifications and Wi-Fi**. This optional
   step lets you handle Android’s permission prompt before it can
   interrupt an inbox check. If prompted, tap **Request permission**
   and then **Allow**. In Lab `d613666a30cc`, if Android no longer
   asks, tap **Settings** beside **Request permission**. If only
   **Mailbox activity** is off, tap **Open settings** to turn it on.
   On older builds, open **Android Settings → Apps → Wobbegong Lab →
   Notifications**. Return to the app. If sign-in didn’t reopen,
   tap **Link device** and then **Already linked? Reopen
   saved link**. Check the settings again. Connect to unmetered Wi-Fi
   without a VPN. If the battery check fails, charge the phone and retry.
   This step only checks local settings. It leaves your link locked
   and starts no background jobs.

   In Lab builds from this source, enter the linked phone’s passphrase
   and tap **Review background checks** at sign-in. The vault checks
   each inbox against the built-in router key, even if you never saved
   the address. One group opens directly. If more than four chats
   qualify, compare the full contact IDs and choose a group. In Lab
   `28b44dd0370b`, you can also search for individual
   inboxes and select up to four to check now. In the review, you can
   select fewer of those chats for background delivery. If none
   qualify, tap **Review inboxes for new texts** below the notice to
   check setup or renewal without unlocking again. This also works if
   the last group expires while you choose. In `lab-d7ea45dcab3d`,
   close and reopen **Saved link** to reach that button.

   If the link is already open or your build lacks the shortcut, look
   under **Saved inboxes**. Tap **Review background checks** for a saved
   router or **Review lab background checks** for the built-in router.

   These options open **Receive only** with the contacts and pinned
   router selected. Check the address, key and full contact IDs.
   Opening the form sends nothing and schedules nothing. The check
   leaves drafts queued. A reply submitted earlier can still arrive.

   To choose inboxes manually, select **Receive only** to keep drafts
   queued or **Check inbox** to retry them now. Select one contact
   and up to three more under **Check other inboxes too** on the same
   router. Leave history sync off and select **After this check, ask
   to save sealed copies**.

   In Android Lab builds from current source, check the deadline under
   **Keep checking while the app is closed**, even for one inbox.
   Android may run its first check after a short approval expires.
   If all selected inboxes have short approvals on the verified Lab
   router, **Receive only** offers **Wait here for up to 30 seconds
   instead**. Tap it to turn off background checks for this request.
   Review the same chats, enter your passphrase again and confirm.
   Keep the app open during the wait. Queued replies stay on the phone.

   For a group, look under **Keep checking while the app is closed**.
   All chats start selected. Check each full ID and access deadline.
   Uncheck any chat you only want to check now. For example, if one
   approval ends in ten minutes and another lasts all day, leave only
   the second checked for background delivery. Both chats still get
   the foreground check. The shorter approval then has no effect on
   the second chat’s background schedule. This choice applies once.
   In builds from current source, **Leave 1 short approval out of
   background checks** removes approvals ending within 15 minutes
   and 20 seconds, when at least one longer approval is selected.
   The number varies. This covers Android’s first scheduling window.
   Review the remaining IDs and confirm again. Chats you unchecked
   stay unchecked.
   To skip background checks entirely, clear **After this check**.

   Enter the linked phone passphrase and confirm.
   Every chat must pass the initial access and router checks. After
   that, if a chat you left unchecked fails to connect, you can still
   approve the selected chats in the Android prompt. Use **Recheck 1
   inbox · Receive only** to retry the failed chat separately. If a
   selected check fails, no prompt is offered for that group.

   In Lab `28b44dd0370b`, tap **Review background checks for 1
   ready inbox** (the count varies) to continue with the selected chats
   that succeeded. Chats you unchecked stay out. This opens **Receive
   only**, even if you used **Check inbox** before. Check the IDs, enter
   your passphrase again and confirm. Android still asks before scheduling.
   You can instead retry the failed inboxes first.

   If Android requests notification permission,
   allow it and repeat the check after reopening the link.
3. Check that the inbox count in the Android prompt matches the
   chats you kept for background delivery. By default, all checks
   stop at the first inbox deadline. In Lab builds after `3f253387995d`,
   if the deadlines differ, you can select **Keep checking remaining
   inboxes until their own deadlines**. For example, if one inbox
   expires in ten minutes, the next scheduled check can skip it and
   still check a second inbox approved for several hours. This choice
   applies only to the current schedule and never renews access.
   In the current source, this also works when the shorter approval
   ends during its own check. The app discards the late result and
   continues with eligible inboxes. An earlier worker failure can
   still stop the schedule.
   With several inboxes, Lab build `741941659e27` also offers **If a router
   response is lost, skip that inbox and keep checking the others**.
   This starts off each time. It leaves the deadline choice unchanged.
   Tap **Close and check**. Leave the router and contacts running. With the original
   desktop closed, have each contact send a distinct text. The app waits
   at least 20 seconds from your tap before contacting the router and
   checks the battery and approved Wi-Fi.

   On Android 12 or newer, the app can ask for [expedited scheduling](https://developer.android.com/reference/android/app/job/JobInfo.Builder#setExpedited(boolean))
   for the first check only. In Lab `d613666a30cc`, if the battery is
   low or Android cannot confirm its status when you tap **Close and
   check**, the app asks Android to wait for enough power. Charge the
   phone now. The regular job requests a 15-minute window after the
   initial delay. The same window applies on older versions of Android
   or if Android declines expedited scheduling. If the battery check
   still fails when Android starts the job, the schedule stops.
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
   **Saved link** at the empty device passphrase field. On earlier builds,
   look for **Use an existing account on this device** and open it if needed.
   The alert cannot choose a chat or submit the form.

   If **Read saved activity** appears, you can choose it with your
   device passphrase to read the oldest unseen text or linked reply.
   If more than one chat has activity, the phone waits for you to
   choose a chat. Opening a page clears both kinds of reminders on
   that page on this phone. This works offline and sends no receipt.

   To see the directory without displaying texts, use **Reopen saved
   link**. After you unlock, the phone lists the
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
6. Reconnect the router. On Lab builds with **Review receive only**,
   compare the listed IDs with the chats that received sealed copies.
   An older unread text alone does not put a chat on this list.
   Reading a saved page offline leaves the review available.
   In APK `741941659e27`, use the shortcut before locking again.
   In Lab build `3ff17ee08486`, you can lock the phone or restart the app
   while offline. Unlock the saved link when you reconnect. The encrypted
   inbox keeps the reminder until a completed foreground inbox check or
   the end of that approval. Only current inboxes on the pinned router
   are offered. Review each group of up to four IDs separately or
   [choose individual inboxes](#choose-which-inboxes-to-check).
   In Lab `35d171108ab9`, you can also review, save, edit
   or remove drafts offline before returning receipts. The reminder
   stays available when the vault confirms the same inbox, router key
   and deadline. If it disappears, reopen **Saved link** and check
   the approval before retrying. A local edit never returns a receipt.
   Tap the button to review the selected inboxes and pinned router.
   Enter the phone’s passphrase, confirm and tap **Receive only**.
   The summary leaves chats closed and queued replies unsent. Clearing
   a reminder means you checked the inbox. Only the sender can confirm
   that the receipt arrived.
   For other inboxes or earlier builds, choose **Receive only** in
   each chat. Verify that each text appears once in the correct chat
   and each contact receives its device receipt.

The app keeps each temporary tunnel key in memory. Time spent reviewing
the prompt counts toward the limit. Returning to the app or ending its
process clears the schedule. The eight-hour limit applies to every
inbox. With separate deadlines, the phone discards each expired key
and checks only the remaining inboxes. A notification cannot outlast
the last inbox that reported activity in that check. If expiry
interrupts a running transfer, the schedule can end early. Reopen the
link to check the remaining chats again.

If a verified router drops the final response for one inbox, the phone
discards that inbox’s temporary key and finishes checking the other
selected inboxes. By default the schedule ends there. If you opted to
keep checking the others, the phone can schedule another check for
inboxes that still have access. The original Wi-Fi, battery, permission
and time limits still apply. An empty result from the remaining inboxes
cannot clear an earlier alert. Other errors, including a failed router
handshake, stop the job immediately. To retry the skipped inbox, reopen
the link and choose **Receive only**.

#### Recover after an interrupted background check

Lab build `741941659e27` can warn you once after unlock if a router
response went missing. Lab builds from this source can also warn you
if Android cancels a job, the approved Wi-Fi connection is lost during
a check or the worker stops early. Opening the app intentionally ends
the schedule. The warning lives only in memory and can disappear if
the app process ends or the approval expires.

In Lab builds from this source, the warning can explain why a check
stopped. If Android could not confirm enough battery, charge the phone.
If the approved Wi-Fi was unavailable, reconnect and verify the router.
If notifications were blocked, allow **Mailbox activity** in Android
settings. If a router response was lost, check for a missing text or
receipt before retrying a reply. Fixing a setting starts no checks.
Use the steps below to catch up, then approve a new schedule if needed.

1. Reconnect to the test router and unlock **Saved link**. Use
   **Review receive only** for chats that received sealed copies.
2. Under **Review for missed texts**, compare the full IDs. The warning
   contains no chat ID, so this list can include chats outside your last
   schedule. It offers other active inboxes that the vault matched to
   the built-in router. Check up to four at a time.
3. In Android Lab `aa39c3a6e8f5`, **Review both lists** lets you return
   receipts and check for missed texts in one step. It appears when
   both lists together have up to four inboxes and the vault confirms
   the same Lab router for all of them. Compare every ID, including
   those outside the last schedule. To check fewer chats, choose a
   separate list or [select individual inboxes](#choose-which-inboxes-to-check).
4. Review the address and key. Enter the device passphrase and confirm
   **Receive only**. This checks for new texts and returns receipts.
   Drafts stay queued. If a chat is missing, check its approval and
   router separately.

To resume background delivery, review and approve a new schedule.

#### Choose which inboxes to check

In Android Lab `d613666a30cc`, open **Choose which inboxes to check**
after unlocking **Saved link**. This appears when at least two recovery
inboxes match the built-in router. **Saved copy** means the phone
received mail while closed. **Check for missed texts** means a check
stopped and Android could not identify the affected chat.

1. Compare the full contact IDs and select one to four inboxes from
   either list. Nothing starts selected. With more than four inboxes,
   search by name or ID. Checked chats stay visible.
2. Tap **Review**. Check the selected IDs and router. If a name or
   approval changes, review the current list again.
3. Enter this phone’s passphrase and confirm **Receive only**.
   The phone checks only the selected chats and returns their receipts.
   Unchecked reminders stay available. Drafts stay queued and background
   checks stay off.

#### Background check limits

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

In Android Lab build `5f9cbaa3aeed`, a new or renewed day approval lets
the contact send up to four ordinary texts per chat before you unlock
the phone. Update the phone, original desktop and contact first. Older
clients may reject the new signed request. Earlier approvals keep their
original limits. A 15-minute preview allows one outstanding text.

The next group waits until the contact receives all outstanding
receipts. An intervening reply from another linked device also holds
later texts in order. The limits on space and time above still apply.

The worker cannot unlock the vault, read text, send a reply or acknowledge
the router’s queue. A signed revocation or an expired grant prevents
the phone from importing the batch.

### Exchange offline texts on a linked phone

Use disposable profiles in a development build. The original account
and the contact must already have a verified conversation without a
deletion timer. Use accurate clocks. Paired browsers cannot use this
feature.

With Android Test `6b2f407bc577`, nearby phones can exchange these encrypted packets by camera
without a router, ADB or clipboard. Each transfer is manual. Keep both
screens private. For multiple QR codes, tap **Play parts automatically**
and hold the other phone over the display. You can also show a missing
part manually. Scanning only fills the code field. Check the IDs and
enter a fresh passphrase to continue. If the camera is unavailable or
the code is too large, transfer the entire encrypted code privately.

1. On the linked phone, reopen your confirmed link. In the default
   **Phone only** mode, open **Linked inbox · Preview**, choose **Use
   Offline mode**, check the box to disable inbox checks, enter the
   separate device passphrase and tap **Restart now**. This disconnects
   the phone from the mesh. Reopen the link and choose **Offline texts ·
   Preview**.
2. Choose **Create a request** and enter the contact’s full account ID.
   Check the IDs and confirm with the device passphrase. Show the QR
   codes for the offline request. The 15-minute window starts when you
   create the request.
3. On the original phone, choose **Approve my linked device**. Select
   the verified contact and enter the full device ID from the linked
   phone. Tap **Scan offline request**, review and approve. Show the
   resulting offline approval privately to the contact.
4. The contact chooses **Accept a contact’s linked device**, selects
   the original account, checks the linked device ID independently and
   taps **Scan offline approval**. Once accepted, the original device
   can stay off for the rest of the session.
5. The contact sends first with **Create a text code**. On the linked
   phone, choose **Read an incoming code**, enter the same contact ID,
   tap **Scan offline text** and confirm. Reverse the roles to reply.
   A missed scan can be retried with **Get the last outgoing code**.
   This uses the same packet. An already imported packet is rejected.

For steps 3 and 4 on Linux, use the [CLI and code conversion instructions](../wobbegong-secure/README.md#exchange-offline-texts-from-a-linked-device).
Linux can also [show encrypted QR codes to an Android phone](../wobbegong-secure/README.md#transfer-a-code-between-linux-and-android).
Keep the camera open while the Linux user scrolls through the parts.
For Android to Linux, transfer the full encrypted line privately.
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

**Scan a router invitation.** In a Linux development build after
v0.1.4, run `wbg router invite --qr` on the trusted router for a LAN
invitation. The command won't print a loopback QR. For a test tunnel,
paste the complete loopback invitation or scan it from a connected
phone. In Android Test `f9fb7de064ba`, tap **Choose a router** in Chats and find
**Connect another router → Scan router QR code**. This accepts a private
IPv4 address or the loopback test tunnel. If granting camera access
locks the app, unlock it and tap Scan again. Compare the address,
port and full public key before tapping **Connect**. Scanning alone
does not contact the router. Editing the address clears the key.
This connects the router without changing your Home relay.

**Set Home from an invitation.** Before unlocking the phone app,
scan the terminal using a trusted offline QR reader and copy the text.
In Chats, tap **Choose a router**, then **Use an invitation**. Paste
the text and tap **Set Home relay and connect**.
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
   If Android asks for notification permission, allow it. If the prompt
   no longer appears, Android Test `f6062b771c66` offers **Settings** beside **Request
   permission**. If only the **Mailbox activity** channel is off, choose
   **Open settings** to turn it on. Return to Wobbegong, unlock again
   if needed and reopen **Mailbox notifications**. Permission alone
   starts no checks.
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

**If you linked the phone to a desktop account**, open **Use an existing
account on this device**. Reopen the saved link with the passphrase you
chose for this phone. The desktop cannot reset that passphrase. If you
lose the phone, [revoke its device ID on the original desktop](../wobbegong-secure/README.md#revoke-a-device-link).
Review pending notices for contacts. An offline phone can still display
saved messages. To use a replacement phone, [link it separately](#preview-a-desktop-account-link)
and approve the chats you want to share.

**If you created a separate account on the phone**, the desktop cannot
unlock, reset or revoke it. Warn trusted contacts privately through
another channel if someone else may have access. If you start over,
verify the new account with each contact again.

## If Wobbegong cannot start

On a slow first launch, Android Test `464285be7c71` can show **Wobbegong
took too long to start** before the sign-in screen appears. Android
Test `8f8de9042d38` gives the local engine 15 seconds to start and allows
up to 45 seconds for WebView to load the controls. Putting the app in
the background still closes the session.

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
**Version & updates** on the unlock screen or in **Settings**.
With an open vault, the app asks before leaving chat. **Cancel** keeps
your session open. **Check passphrase** takes you to the check inside
your vault. If you are unsure of the passphrase, check it first.
**Continue** stops the chat engine, locks the vault, ends calls and
clears unsent drafts.

From the unlock screen, the version screen opens directly. You can also
use the button on the startup error screen or long-press the launcher
icon after the first launch if your launcher supports shortcuts.

The screen shows the installed version and build number. **Ask first** is
the default on new and existing signed Trial installations. This update
resets an earlier **Manual** choice once. Switch back to **Manual** to
stop scheduled checks. The app remembers your new choice on subsequent
launches and upgrades. To check once in either mode, tap
**Check for updates** to download and verify the universal APK.

**Ask first** checks when due and every 15 minutes while the main app is
in the foreground on an unmetered connection. Checks contact GitHub and
reveal your IP address. The first check and a changed file can download
up to 128 MiB to verify the APK. If GitHub
provides no reliable file identifier, use **Check for updates** manually.
An unchanged identifier skips the download. Test and Lab builds have no
trial update channel.

An automatic check shows a notice only for a newer, compatible signed
build. It discards the temporary APK. Save drafts before opening **Version
& updates**, then tap **Check for updates** to download and verify the
current file again. No app update service runs in the background.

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

Before using `--camera`, check the emulator screen for a system dialog.
For example, if **System UI isn’t responding** covers the app, choose
**Wait** and let Android recover. The driver stops before tapping if
Wobbegong lacks input focus or the tap would fall outside the WebView.
It waits up to 30 seconds for a live preview frame before supplying
the QR image. `ScannerNotOpenedException` means the driver never saw
an open scanner. `CameraFrameTimeoutException` means it saw the scanner
but no live frame. Check that the emulator has a rear camera enabled.

Use the [Android build setup](#build-on-x86-64-linux) above. Choose the
universal APK or build with `--abi x86_64`. Install Python Playwright with Chromium, Python
`pexpect`, ADB and `zbarimg`. Run the following on the Linux test host with the emulator’s
explicit ADB serial and the path printed by the debug build.

```sh
cargo build --locked -p wbg-daemon --bin wobbegong --bin wbg --bin wbgd
python3 clients/wobbegong-android/tests/linked_inbox.py \
  --serial "$ANDROID_SERIAL" --sdk "$ANDROID_HOME" --apk "$TEST_APK"
```

Add `--android-pair --camera` to test both Android roles on one
disposable emulator. Start with only the Owner user and allow Android
to create a second user. Both use the same APK with separate app data
and different passphrases. Each switch force-stops the previous app.
The driver removes the user it created when it exits. If the host is
interrupted, reset the disposable emulator before running another test.

#### Link two separate Android emulators

For a foreground test across two Android installations, start two clean
x86-64 emulators with working rear cameras. Wait for each launcher to
respond. Each emulator must have only its Owner user and no Wobbegong
test packages. Set `ANDROID_SERIAL` to the original device and
`LINKED_SERIAL` to the phone that will receive new messages.

```sh
python3 clients/wobbegong-android/tests/linked_inbox.py \
  --serial "$ANDROID_SERIAL" --linked-serial "$LINKED_SERIAL" \
  --sdk "$ANDROID_HOME" --apk "$TEST_APK" --android-pair --camera \
  --new-messages-only
```

For direct messaging, use the [universal Lab APK](#use-a-private-router-on-an-arm64-test-phone)
as `TEST_APK` and add `--lab-router "$PIN_FILE"` to the command above.
Both emulators need a route to that private address and no existing ADB
TCP mappings. Keep `--new-messages-only` for this Lab test. ADB controls
the emulators over a separate socket. The standard Test APK uses ADB
forwarding for messages.

The driver installs the same signed APK on both devices. The linked
phone creates its own vault and requests new messages for one chat.
The driver stops each app before opening the other and removes both
installations on exit.

Universal Lab `3aa0ef60b34f` passed this check on two stock Android 15
x86-64 emulators. The linked phone received a text with the original
app stopped and replied after a restart. The original recovered the
text and reply once each. After revocation, the contact showed no
active linked device. Both emulators shared a host and used supplied
QR images. Physical scanning and independent networks remain untested.

For two chats, add `--private-group --group-qr`. Universal Lab
`3aa0ef60b34f` with driver `856f969` passed on separate emulator hosts
with stock Android 15 as the original and GrapheneOS 17 as the linked
phone. The original, private router and two Linux contacts shared one
guest. The linked phone recovered both requests after restart. After
separate approvals it received and replied in both chats while the
original was stopped. Each contact received only its own reply, once.
The original caught up without duplicates and both contacts removed
the revoked device. A previous run on two stock emulators sharing one
host stopped at the second approval. Its cause remains unconfirmed.

#### Other Android pairing options

For one chat without a contact copy, use
`--android-pair --camera --new-messages-only` with the SDK, APK and
device serials. Omit `--private-group` and `--group-qr`. Use the app and driver
from the same development version. The original opens
**Set up new messages only** after approval. The linked profile reads
the separate contact and router codes and creates a private request.
The original then reopens **Manage device…**, selects the same router
and scans the four request images. The linked profile must retain its
receive-only setup wait when it scans the router after restarting.
With the original stopped, the driver receives the first text and
sets a private name on the linked profile. After restarting, it finds
that name and checks the full ID. It opens **Add another chat**, checks
that the contact, router, passphrase and consent are empty, then returns
to the existing chat to reply. The driver also checks catch-up and
revocation. It feeds QR images to the app’s decoder while the camera
preview is open. A physical camera still needs a separate check.

Add `--share-multiple` to `--android-pair --camera --new-messages-only`
to set up a second chat after receiving a text in the first one. The
linked phone searches for the second contact’s full ID. The original
reviews a separate request for that contact under the existing device.
With the current driver, both inboxes use the summary view. The linked
profile names the first chat without opening the text. After a restart
it opens **Find unread chats**, reads the second chat and checks that
only the first chat remains. It then reads that chat and verifies that
the filtered list is empty. Use a build with the unread filter for this run.
The driver checks the two replies in separate conversations, verifies
catch-up on the original and checks both contacts after revocation.
Without `--new-messages-only`, `--android-pair --share-multiple` copies
both contact names and approves only one inbox.

To run that two-profile check over a private network, [build the
x86-64 Lab APK](#test-a-direct-connection-between-disposable-guests)
and add `--lab-router "$PIN_FILE"` to `--android-pair --camera
--new-messages-only`. Use the pin from the running disposable router.
The original profile opens **Use lab router for approval**. The linked
profile taps **Use lab router** when creating its request and again
after restarting. The driver rejects a router image at either step
and checks the full selected address and key. It requires an empty ADB
TCP forwarding list at each launch. ADB still controls the emulator
over a separate local socket.

With the default pair options, the linked user requests one verified
contact. The original scans that request and copies only the name, ID
and signed device list. Use a matching APK and test driver.
The linked app scans the encrypted copy
and verifies it matches the original before importing. It scans the
separate router code after **Set up this inbox**. The original scans the four inbox
request images and offers the approved router again. After restarting,
the linked app reopens the request and scans that second invitation.
A Linux contact accepts the device and sends a new text while the
original is stopped. The linked app saves the router on receipt,
restarts and replies using the address filled by **Write a message**.
The check looks for earlier messages leaking to
the linked user, missing or repeated texts after restart and continued
delivery access after revocation.

Add `--share-multiple` to `--android-pair --camera` to copy two
verified contacts without messages. The original app checks the
contact picker below the router QR before the user switch closes it.
The linked app selects one full ID from the import. The original
reopens **My devices** to scan that request. The other contact must
have no linked delivery destination.

Use `--camera --new-messages-only` with a Linux original and a single
Android user to check the same account on separate devices. Use the
standard test APK and a disposable emulator. The driver links the phone,
scans two IDs together and gets separate approvals without copying
names or history. It stops the Linux original before either contact
accepts. It then names the second inbox before its first text, restarts
the phone app and scans the original’s fresh search QR. It checks that
each reply reaches only its intended chat and that the signed revocation
still applies after reopening. This path uses ADB forwarding and supplied
QR images.

Add `--contact-list` to `--camera --new-messages-only` with a Linux
original to enter both IDs from the displayed list. The driver fills
the Android text field directly. It restarts the app before sharing
either request, opens **Choose pending inboxes** and checks that both
IDs start unselected. Recovering the codes requires another router
scan, passphrase and confirmation. The other QR steps still use
supplied images. This does not exercise the Android clipboard or a
physical camera.

Android Test `f7a69dd20e65` passed this check on stock Android 15
with the Linux original on the same test host. Both contacts received
exactly one reply in the intended chat while the original app was
stopped. The phone still showed the link as revoked after reopening.

Use `--android-pair --camera --private-group --new-messages-only` to
scan two new IDs without importing contacts or history. The driver
supplies QR images to the decoder on the linked profile. It restarts
the app before sharing either private request, then recovers both
codes. The original profile approves each request separately. The
first chat must work while the other still awaits acceptance. After
the second contact accepts, the driver checks replies, catch-up and
revocation in both chats.

Add `--group-qr` to exercise **Choose chats together**. The driver checks
that the QR contains exactly the two selected public IDs. It restarts
the linked app and scans the same code again to recover both requests.
After approving one chat, the owner checks the shortcut for the other
chat, then selects both again. The app must withhold the QR and require
a fresh review of just the unapproved chat. Each contact still accepts
independently. Leave this option off to exercise separate scans.

With `--group-qr` and no renewal or background check, the original
profile generates a fresh search QR for both approved IDs. With the
original stopped, the linked profile names the second inbox before any
text is sent to it. After a restart, it scans the search QR, checks
both IDs and searches by the private name. Only the second chat should
match. The driver then checks replies, catch-up and revocation.

Android Test `12e311486bd3` passed the [two-emulator flow](#link-two-separate-android-emulators)
with stock Android 15 as the linked phone and GrapheneOS 17 as the
original. The linked phone recovered both requests after restart,
named the empty inbox and found both approved chats again. With the
original stopped, each contact got one reply in the right chat. On
reopening, the original showed both conversations without duplicates
and attributed the replies to the linked phone. It sent another message
and revoked the device. Both contacts then showed no active destination.

In an earlier single-emulator run, two stock Android 15 profiles
confirmed the link before a System UI dialog interrupted the first scan.
The driver allows up to two minutes for a new profile’s first unlock
and follows a replacement activity during sign-in. It never replays
a submission after an activity restart.

The same APK passed `--camera --new-messages-only` on a GrapheneOS 17
x86-64 emulator with a separate Linux original. The phone kept the private
name after a restart and found both chats using the search QR. With the
original off, each contact received one reply for its own chat. The phone
applied the signed revocation and still showed the link as revoked after
reopening. This run used supplied QR images and a forwarded router.

Add `--private-renewal` to the `--group-qr` run to test renewing both chats
for a day before replying. Use a fresh test emulator and leave
`--background-inbox` off. The original profile restarts between the two
approvals, then stops before either Linux contact accepts. The linked
profile must check both confirmations together, receive one new text
per chat and reopen each chat to reply. The original profile must then
catch up without duplicates and revoke the device.
Keep the private fallback codes out of the test so a missing routed
approval remains visible.

Add `--recover-renewals` to `--private-renewal` to stop the linked
app before either renewal code leaves it. After a cold restart, the
driver reopens **Pending inbox renewals** and reviews both requests.
It checks the locked duration, blank router and fresh consent, then
uses only the recovered codes for the original device’s approvals.
The same delivery, catch-up and revocation checks follow.

Android Test `8403063d7633` passed this restart check on a stock
Android 15 linked emulator and a GrapheneOS 17 original on a separate
host. Both Linux contacts accepted the recovered renewals with the
original app stopped. Each received exactly one reply in the intended
chat. The original caught up without duplicates and revocation removed
the linked phone from both contacts. This used ADB forwarding and
supplied QR images. The test did not change the device list before
renewal or exercise the paused-inbox shortcut.

For the private renewal check, build the Linux `wobbegong` client from
the current source. The driver checks `target/debug` before
`target/release` and then the shell path. With an older client, both
Linux daemons returned zero offers even before the original app stopped.
With `1cc77f5` and stage counters, each returned one offer before and
after the stop. The earlier failure remains unexplained.

Universal Android Test `26a5aa507675` passed the two-ID setup check
without private renewal. That run used two profiles on one GrapheneOS 17
x86-64 emulator and two Linux contacts.
The linked profile sent a reply to each contact while the original
app was stopped. Both chats caught up on the original device and
revoking the link removed both delivery destinations. This run used
ADB reverse and QR images supplied to the decoder. Physical camera
capture and independent phones remain unverified.

To check background delivery during that two-ID setup, use the
[private network fixture](#test-a-direct-connection-between-disposable-guests)
with mailbox copies enabled and add `--lab-router "$PIN_FILE"
--background-inbox`. Use a clean x86-64 emulator with unmetered
Wi-Fi and mobile data off. On a host-forwarded emulator, also follow
the [Wi-Fi prerequisites](#prepare-wi-fi-on-the-grapheneos-emulator)
and add `--host-forwarded-emulator`. The driver grants notification
permission, temporarily disables Wi-Fi for the offline read and
reenables it afterward.

The second inbox waits for acceptance and requests background checks
in the same form. Android must offer exactly one inbox. After **Close
and check**, the second contact sends a text. The driver waits for one
sealed copy and a generic notification, opens the text offline and
checks that the sender still has a pending delivery. It restarts the
app and uses **Review receive only · 1 inbox** to return the receipt.
The sender’s queue must clear before either profile sends a reply.

#### Set up a copied contact and a new ID together

Use `--android-pair --camera --private-group --search-setup` with the
standard test APK. Add `--linked-serial "$LINKED_SERIAL"` for a
[second emulator](#link-two-separate-android-emulators). Run this
separately from the five-contact and group QR scenarios.

Android Test `bfee26c54d94` passed all five steps on separate emulator
hosts with a GrapheneOS 17 original and a stock Android 15 linked phone.
Both contacts received exactly one intended reply. The original caught
up without duplicates and both contacts removed the revoked device.
The test used supplied QR images and ADB forwarding. It used the
search field in step 4. Android Test `f7a69dd20e65` adds the
[Choose pending inboxes shortcut](#recover-selected-inbox-requests-after-a-restart).

1. Verify two contacts on the original Android installation. Copy only
   the first contact to the linked phone, leaving earlier texts private.
2. Restart the linked app and search for both full IDs, entering the new
   one first. Check that search finds exactly one saved contact. Open
   **Set up new messages only** and check that both IDs start unselected.
3. Select both. Verify the saved and new labels against their full IDs,
   choose the router and confirm. Restart before sharing either code.
4. Search again. Both pending inboxes should appear. Under **Wait for
   inbox setup**, select both and tap **Review 2 private request codes**.
   Check that the original duration is fixed and the router, passphrase
   and consent are empty. Scan the router again and recover both codes.
5. Approve the two requests separately on the original device and stop
   its app. Have the contacts accept at different times. Check delivery
   and replies in each chat, then reopen the original app to check
   catch-up and revoke the link.

#### Copy two or more contacts before setup

Use `--android-pair --camera --private-group` to test two private
inboxes after copying contact names.

1. On the linked phone, confirm the link and choose **Prepare a
   one-time copy**. Check that it asks for a fresh passphrase before
   creating the update request.
2. On the original phone, reopen **NET** after restart. Display the
   saved router QR, then close it. Feed that image into **Scan router
   QR code** under **Connect another router** and compare the full
   invitation. Close the review without connecting again.
3. Transfer two contacts without texts. On the linked phone, scan the
   encrypted copy and choose **Review all 2 inboxes**. Restart before
   submitting. Reopen **Set up new inboxes**. Check that neither ID
   is selected, then select both and request their inboxes.
4. Restart again before showing either request to the original phone.
   Recover both requests using the router QR from **NET**.
   On the original phone, scan each recovered four-part request.
   **Review another request** must keep the device and connected router
   and clear the first approval and consent.
5. Stop the original app. Have only the first Linux contact accept.
   Check both inboxes. The linked phone should save the router for
   the first chat and offer **Wait for setup** for the second alone.
6. Restart the linked app before the second contact accepts. Choose
   **Review inbox setup** and verify the pending contact. The router
   field must be blank. Choose **Use matching inbox router** and verify
   that this clears the passphrase and consent without another scan.
   Start the wait with fresh consent, then have the second contact
   accept and send a text. Restart the linked app before replying
   to each contact. Verify each reply reaches only the intended chat.
7. Reopen the original app. Check both chats for missing messages,
   duplicates and incorrect attribution. Revoke the device and check
   that both contacts lose the delivery destination.

Add `--choose-inboxes` to this run to copy five contacts and request
only two inboxes. Check that **Choose contacts without texts** starts
with no contacts selected. After restart, use **Manage device…** to
reopen the picker. Search by full ID and review the five names.
After import, select two and check the review before submitting anything.
Restart the linked app and choose the same two from **Set up new inboxes**
with a fresh selection. After recovering both requests, use **Next
contact** and check that the previous QR code closes. On the original,
use **Manage device… → Use a private inbox code** for the first request.
Check the device and selected contact before choosing a router. While the original
app is stopped, verify that the other three contacts have no linked
delivery destination.

Android Test and Linux `3f253387995d` passed the five-contact check.
The original reopened the contacts-only picker and reviewed a private
request by full contact ID under **Manage device…**. The earlier run on
`ac194b6a919f` used **My devices** in the verified chat. Both runs used
two users on the GrapheneOS 17 x86-64 emulator (build `2026122100`).
Only the two selected contacts gained a delivery
destination. The two-contact run also passed on `f9fb7de064ba`.
Android decoded the encrypted contact copy and the router QR from
**NET**. The linked app resumed before and after request creation.
Earlier texts stayed private. With the original app stopped, each
reply reached only its intended chat. On reopening, both original
chats showed their four expected texts once each, including the
linked reply. Revocation removed both delivery destinations.
This used ADB reverse and supplied QR images. The ARM64 library
matched the inventory. Physical delivery and optical scans remain open.

Universal Android Test and Linux `ed983ade7fe3` passed the two-contact
check on the GrapheneOS 17 x86-64 emulator (build `2026122100`).
Only the chosen contact had a delivery destination. The original
showed all four texts once each after restart and identified the linked
reply. The contact’s delivery list was empty after revocation. The run
used ADB reverse and QR images supplied to the scanner. The linked
app used scanned invitations and then its saved router without typing
the pin. Optical capture and delivery between physical phones remain open.

Use `--phone-owner --camera` to make Android the original account and
an offline Linux profile the new device. This check uses ADB for the
test driver only. It requires no messaging router. The emulator opens
the camera and feeds the desktop’s request and separate device ID
images to the installed scanner. The driver compares all eight groups
before approving. The driver discards the first approval code and
force-stops the app. After a cold restart, it unlocks the original
vault and scans the separate device ID in **Find a device**. The scan
must find the saved record without opening device management, filling
the approval form or revealing a code. The driver selects the result,
compares all eight groups and enters the passphrase to recover the
QR code. Linux reads the recovered approval and account
ID from separate QR codes, confirms the link and requests a one-time copy.
The phone scans the request and sends only the device list. Linux must
import its own approved device ID, then lock the link when it receives
the phone’s signed revocation. No original account vault should appear
on Linux.

Before the restart step was added, Universal Test and Linux `de74ae2e3d04`
passed the original check on the GrapheneOS 17 x86-64 emulator
(build `2026122100`). The phone selected
**Manage device… → Prepare device list update** and scanned the Linux
request. Linux imported the device list and honored the subsequent
revocation. Optical capture needs a physical device.

Use `--phone-owner-inbox` for the reverse messaging flow.
The original account lives on Android. The driver saves **Router only**
from the app menus and restarts the app. By default it connects to a
disposable loopback router through ADB reverse. For a direct connection,
[build the x86-64 lab APK](#test-a-direct-connection-between-disposable-guests)
and add `--lab-router "$PIN_FILE"`. The driver requires no ADB TCP
mappings, chooses **Use lab router**, compares the entire pin and
checks that no connection starts before **Connect**.

Add `--routed-approval` to `--phone-owner-inbox` to send the signed
approvals from Android to Linux and from Linux to Android, including a
renewal. The linked device still passes its initial request privately
to the original. The driver never transfers the approval fallback codes.
With a private request and no `--camera`, the driver closes the approval
result, opens **Review inbox approvals** and selects the same contact
under **Contact missed an approval**. It checks that the router, code,
passphrase and consent are clear, then submits the same request again.
The Linux contact must see only one pending approval.

Universal Lab `131484b2687d` passed this check on a stock Android 15
x86-64 emulator. The Linux contact accepted with the original phone
stopped. The linked Linux app exchanged messages, the original caught
up after restart and the owner revoked the link. The same Android app
also accepted, renewed and stopped delivery as a contact. The emulator,
Linux apps and private router shared a guest. ADB controlled the test
without forwarding messages. Grouped private recovery on the linked
phone and a physical ARM64 run remain open.

With `--camera` and a private request, the driver also checks that the
original phone can prepare the approval from the verified chat. The
linked phone’s private request test with `--lab-router` checks a wrong
key first, then taps **Use lab router** and submits the selected pin.

With `--phone-owner-inbox --camera` and no `--routed-request`, Linux
displays the private inbox request as four QR codes. The driver opens
the Android camera and passes the four desktop images through the native
decoder. It checks that scanning clears prior consent, that the phone
received the exact encrypted request and that earlier texts stay off
the linked computer. This does not test optical capture.

Add `--approval-qr` to `--phone-owner-inbox --camera` without
`--routed-approval` to check the reverse handoff. Use the matching
Linux client for both desktop roles. The Android contact scans the
reopened linked device’s ID first, then the original Linux device’s
four approval frames for setup and again for renewal. The driver checks
that the ID scan leaves the approval empty, compares each sealed code
and requires a fresh passphrase and consent after each scan. It also
checks delivery after renewal.

Android Test and Linux `a6f36d3a06a1` passed the `--approval-qr` check on
one GrapheneOS 17 x86-64 emulator with ADB reverse. The driver supplied
QR images to the native decoder. Both setup and renewal required fresh
consent. Two-way delivery, restart catch-up, revocation and stopping
delivery passed. A physical phone still needs to capture the codes.

Android Test and Linux `de74ae2e3d04` passed this check with
`--routed-approval` on the GrapheneOS 17 x86-64 emulator (build
`2026122100`) over ADB reverse. With the original phone app stopped,
Linux received a new text and delivered a reply. The two earlier
texts stayed off Linux. After restart, Android showed four messages
once each and marked only the reply as sent from a linked device.
Contact acceptance, renewal, revocation and stopping delivery passed.

Add `--routed-request` as well to exercise [history sharing from
Android](#share-chats-from-android). The driver transfers the initial
history request and encrypted copy privately. Linux then sends the inbox
request directly to the phone. Neither inbox fallback code is read.
After restart, the linked device checks all five texts for duplicates.
Android stops history sync and the linked inbox must still receive a
new text.

Add `--share-multiple` to share two verified chats in one copy. The
driver checks each imported history, sends two routed requests and
approves only one. It checks that the other request still needs review
and that the phone recorded just one approval. It then stops history
sync for the first chat and fetches a new text from the second. Add
`--camera` to open the phone’s camera and feed the linked app’s QR
image to the native decoder. This
checks the preview and scanner but does not measure optical performance.

Android Test and Linux `6fe1a7a3adcf` passed the two-chat QR check on
the GrapheneOS 17 x86-64 emulator (build `2026122100`) over ADB reverse.
Android opened **Review sync for this device** after pairing and
**Review inbox requests for this device** after the history transfer.
Only the selected contact appeared in the local list of approvals.
Linux imported the chats separately and showed all five texts in the
first chat exactly once after Android restarted. After the owner stopped
sharing that chat, a new text arrived through its inbox and a separate
text synced through the second chat’s history. This used a private
transfer for the initial encrypted copy.

The driver waits for the phone to reach the signed request’s issue
second before sending it. An unanswered history pull can retry once
after two seconds with the same sealed request and deadline.

Android accepts a Linux invitation and the driver compares all 60
safety digits on both clients. The phone
sends first and checks for a delivery or read receipt. After the contact
replies, Android approves a separate Linux device and a 15-minute inbox.
The owner reviews that device’s approval before the contact accepts it.

The test force-stops Android and removes any test router mapping before the
contact accepts. Linux must receive a new text and deliver its reply to
the contact. Earlier texts must stay off Linux unless the test explicitly
shared the chat with `--routed-request`. The test then restarts the
app, unlocks the original vault and checks that both earlier texts, the
new text and the reply appear once each. Only the reply should say
**Sent from a linked device**. The phone sends again and checks for
a receipt. The contact must see each Android text exactly once. The phone
reviews the devices for that chat and revokes the link. The test checks
that the phone has no pending notice and the contact has removed the
previously active delivery device.

The same test then switches roles. The contact links a separate Linux
profile and closes the original app. Android accepts the encrypted
approval, sends a new text and receives the linked reply. The original
Linux app must recover both exactly once. The three devices then renew
the short grant for a day and exchange another pair of texts. Android
stops delivery to the linked device, checks its delivery list and
confirms a new direct text still reaches the original.

Add `--miss-signals` to `--phone-owner-inbox` to stop Android through
each one-minute delivery window. After each cold restart, Android must
review and retry the missed attempt. With private approvals, the test
uses **Their delivery devices** and selects the original saved router
after checking the device ID. With `--routed-approval`, it uses
**Review received requests**. The linked profile starts a receive-only
wait after Android confirms the retry. The linked profile must be able to
reply before the first ordinary text and later finish renewal without a
confirmation code. This adds about two minutes and needs no camera.

Use `--phone-owner-inbox --retry-from-result` to keep the Android
contact’s acceptance screen open. The driver compares the displayed
setup deadline with a fresh check, then waits 61 seconds with the
linked client idle. It reviews the matching retry and confirms again
before sending. For renewal, the private confirmation must stay on
screen through a second 61-second wait. Opening the review clears the
code. The linked device must finish over the router. Both waits use
real time and leave the original inbox deadlines in place.

Android Test and Linux `c73a04a08c10` passed this check on a stock
Android 15 x86-64 emulator. With Android stopped, the linked Linux
device received and replied without seeing older messages. Android
caught up after restart and removed the link. As the accepting contact,
Android retried both missed deliveries from the open result. The linked
device replied after renewal and the original saw each message once.
The emulator, Linux clients and router shared one Ubuntu guest with
ADB forwarding.

Android Test and Linux `c42f2dc4bb33` passed both roles on the GrapheneOS
17 x86-64 emulator (build `2026122100`) with a local test router and
manual codes. Both permission views showed the expected approval.
After revocation, the contact’s active delivery list went from one
device to zero and Android cleared the pending notice. As the contact,
Android recovered both missed attempts from **Their delivery devices**
after separate 61-second stops. The linked device started its wait
after the retry was queued and could reply before any ordinary text
arrived. It later confirmed renewal without a code. The original Linux
app showed each text and reply once, before and after renewal. Android
stopped linked delivery and received a receipt for the next regular
text. The test selected a one-day grant. It did not test a full day
offline or delivery on a physical phone without ADB.

Lab APK `5e12b3557202` passed both roles with `--phone-owner-inbox
--lab-router` on the same emulator. The phone reviewed the built-in
pin before connecting and selected the saved live pin for both roles.
The private router received traffic from the emulator host. ADB ran
the driver through a local socket with no TCP port on Android forwarded
to the router. Linux ran both client profiles and the router on one
Ubuntu guest. The direct run covered immediate renewal. The separate
missed-attempt check above used the forwarded connection.

Use `--receive-groups` to link the phone to one account and approve five
contacts individually. The driver opens **Set up new messages only**
and checks for a blank contact, router and passphrase, the 15-minute
default and unchecked consent. After a cold restart without router
forwarding, **Write a message** should open the same blank setup.
The driver checks that groups appear as each inbox becomes ready.
It restarts the phone app with two active inboxes and a third request
waiting. With forwarding off it reviews just the third inbox. After
approval and reconnection, one check should offer all three chats for
review without entering the address for either earlier chat.
It verifies the order of four selected chats and the empty address.
The original desktop app then exits.

Add `--camera` to check two QR handoffs in the same run. With one
inbox ready, the driver scans the second contact’s ID into search.
It must select setup separately. Here the restart happens before
the second request exists. The phone must check the first inbox again
before grouping the two unsaved routes.
With the original app closed, the
driver writes a draft in the second chat and scans the router code.
It checks the quiet inbox with **Queue for next check** selected.
The address must stay blank until the driver turns off queueing.
It then receives the first text beside the draft and confirms the
reply separately. The emulator opens the camera
preview and passes desktop QR images to the app’s decoder. This
does not measure optical capture.

After a cold restart, the driver disconnects the test router and queues
a draft in the fifth chat without entering an address. It restarts the
app and disconnects the router again. It tries **Review queued replies**
with an incorrect passphrase. The empty field should regain focus,
and a default unlock should keep the draft hidden. The driver opens
the queue separately, enters the router manually and opens **Review
send**. Even after entering a passphrase and checking
consent, **Keep queued** must clear the address, preview and authorization.
The driver reopens and edits the draft, appends a second reply and
removes only that reply. Each action requires a fresh passphrase and
confirmation. Once reconnected, it saves the
router for the first, third and fifth chats. The four-chat review must
include the two without saved addresses and start with a blank address.
The driver chooses **Use
matching inbox router** and confirms the check without saving the
address for the other two. The test interrupts the
router after three inboxes receive a text. Progress should advance
from three to four when the phone retries just the interrupted inbox,
then to five after a fresh review of the last chat. Its queued draft
must stay local.

After another cold restart with forwarding disabled, the driver chooses
**Review queued replies** at sign-in. One unlock should show the edited
draft with the address blank. The driver previews a send with the saved
router, enters the passphrase and checks consent. It chooses **Read saved
activity** before submitting. The reader should select the fifth chat,
stay locked and clear the send confirmation. The driver checks that the
draft is still queued and only three addresses were saved. It finds
the chat with the draft by full ID without applying an unread filter,
chooses **Read oldest update** and taps the first read button. It
checks that each chat has its own incoming text exactly once.

After reconnecting, the driver receives one text while editing the
queued reply and another while writing a follow-up. Each receive
requires separate consent and must keep the draft and the original
preview in place. The driver saves the edit and cancels the follow-up.
Only the edited reply should remain queued. Neither draft should
appear on the contact’s device or on the reopened desktop.

The extended check restarts offline and opens **Write a message**.
Four contacts should appear. Searching for the fifth by its full ID
must offer only **View queued replies**. The driver selects a different
contact by full ID, writes offline, reconnects and confirms. It checks delivery before
reopening the desktop.

The driver then queues a draft offline in a chat without a saved
router. After a cold restart, **Review queued replies** must list
both chats without opening either message. The driver enters the
address for the new draft and chooses **Check for new texts · Receive
only**. The summary must leave the incoming text unread and both
drafts queued.

After restarting offline, the driver begins editing the second draft.
It unlocks **Read saved activity** and checks that the incoming text,
original draft and unsaved edit are all visible. It must confirm the
edit separately. It then reads the latest saved page while writing a
follow-up, cancels that follow-up and reopens the queue. Only the
edited draft should remain when it enters the address to preview the send.
Only the selected contact should receive the revised reply after
reconnection and confirmation. The other chat’s draft must stay on
the phone.

The driver saves a second loopback address for the two remaining
chats. Both addresses reach the same test router through separate
ADB reverse mappings. After restarting the phone app, one contact
in each group sends a new text while the desktop app stays closed.
The phone reviews two inboxes, opens **Unchecked since sign-in (3)**
and checks the other three. Each review must select its own address
and require fresh confirmation. The draft must stay queued. The
driver reopens the desktop, checks all five conversations on both
sides for duplicates and wrong recipients, then verifies revocation.
The default run uses manual entry.

Universal Android Test and Linux `4f29cac888a4` passed the earlier check
without the sign-in composer on
the GrapheneOS 17 x86-64 emulator (build `2026122100`). Linux clients
and the router shared one Ubuntu guest. The ARM64 library passed the
build inventory check. Delivery on a physical phone remains open.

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
On the phone, **Review affected inboxes** should offer receive-only
access while sending is paused. Renew for 24 hours without reply
sharing, then check that the original and the contact each receive
the next Android message once.

With the local ADB reverse router and no extra options, the driver
stops the contact before removal. Android sends one
reply and queues a second. After the device list update and an offline
restart, the queue must offer **Check for receipt · Receive only**
without a retry or send action. The contact returns and confirms the
first reply. After another restart, Android renews with the remaining
draft. A receive-only check must leave it queued until the user
confirms **Check inbox**. The original and contact must each show all
five replies once, in order.

Universal Android Test and Linux `b6b18cbe79cc` passed this sequence
on the GrapheneOS 17 x86-64 emulator (build `2026122100`). The original,
linked Linux profile, contact and router shared one Ubuntu guest.

Use `--linked-replies --full-day --paused-renewals` with the local
ADB reverse router to check two chats with reply sharing. The original
removes the linked Linux profile and sends a device list update to
Android. Both chats must pause sending. **Review private renewal for
2 paused inboxes** must start with sharing off. **Request sharing again**
must clear the passphrase and consent. The original approves each code
and each contact accepts separately. The driver checks that the original
and each contact receive one copy of the intended reply.

Use `--linked-replies --full-day --paused-renewals shared` to start
with shared history for both chats. After the device list update,
search for both full contact IDs, choose **Renew paused inboxes
through original device** and select both chats. **Check devices
before sharing replies** must show only the original and this phone.
Returning must preserve both chats, the router and the duration, with
the passphrase and consent cleared. The phone must send both requests
over the shared route without displaying private codes.
The original approves each received request separately. Each contact
still accepts the approval and returns a confirmation code.

On stock Android 15 x86-64, Android Test `4b79c17a39e1` passed this
check with Linux `c73a04a08c10`. The phone showed only the original
device and itself. Both chats stayed selected after the review. The
earlier Android Test `c73a04a08c10` passed with **Review renewal for
2 paused inboxes**. In both runs the original app was stopped during
the first exchange. After Linux removal and renewal, the original saw
each new reply once in the right chat. The emulator, Linux clients and
router shared one Ubuntu guest. Each run took under five minutes with
one-day approvals.

For the same two linked devices and a second verified contact, use
`--linked-replies --full-day --mixed-activity` with the local ADB
reverse router. The second contact accepts a separate preview inbox.
Only the first chat shares replies. While the phone and original
desktop are stopped, Linux sends a reply and both contacts send texts.
The driver removes the test router mapping. Both checks must fail.
**Recheck 2 inboxes · Receive only** must keep the selected contacts
and router, clear consent and ask for the device passphrase. The driver
selects the longer wait and restores the mapping two seconds into it.
The phone must receive both chats without another submission. Each
summary row offers **Read oldest update**. Only the first chat should
show an unseen linked reply alongside its new text. On a second check
of the first chat, choose **Show the summary only** and tap **Read oldest
update**. Check the full ID and both counts. **Read oldest activity**
should appear first with the passphrase blank and no messages visible.
The phone restarts without reading and the driver removes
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
Send a third Linux reply, stop Linux and collect only the summary.
Restart the phone and disconnect the router. In the first chat, type a
draft and choose **Read saved activity**. Cancel once and then unlock
the saved page. Check that the third Linux reply has focus, the draft
is still in the editor and both the passphrase and send consent are
clear. After another restart the other chat must still be unread.
Disconnect the router again and start a new draft. Choose **Read
latest saved messages** with no address. Check the Linux reply.
Reconnect and have the contact send a text. In the same editor,
choose **Check for new messages**, verify the contact and router
and confirm **Receive only**. The new text must have focus and the
other chat must remain unread. After restarting, verify a single
copy of each text. Neither desktop should see the unsent draft.
Checking the second chat with **Read oldest activity** must open its
first new text without showing anything from the first chat.
After removing the Linux link, check each chat separately. The shared
chat should offer receive and renewal while sending is paused. The other
chat should still offer **Write a message**. Renew the first inbox and
confirm the next reply arrives once on the original and contact desktops.

Universal Android Test `658ed5d0da57` passed this sequence on a stock
Android 15 x86-64 emulator. Both reminder counts survived opening the
reader without entering a passphrase and restarting offline. The
original, linked Linux profile, contacts and test router ran on the
same Ubuntu guest as the emulator. The one-day approval sets the
access deadline. The test ran for about nine minutes.

Universal Android Test and Linux `96e9737996b0` passed the offline
read and reconnect checks on the GrapheneOS 17 x86-64 emulator. The
phone reopened the third Linux reply with the router disconnected,
then received another text in the same editor. The second chat stayed
unread. Both desktops showed each linked reply once and neither
received the draft. The Linux apps and test router shared one Ubuntu
guest. This checked the 24-hour permissions immediately.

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

With `--share-multiple --routed-approval` and no group renewal, the
driver restarts the app before either inbox has a saved address.
**Receive only in 2 chats** must select both IDs and leave the address
and authorization blank. After one router entry and confirmation, both
chats must report no duplicate texts. The next check saves one router.
With ADB reverse and foreground checks, the driver also launches the app
through Android Share. Before the group check, it disconnects the router
and searches a filtered chat for one unread text. The first Android Back
key must clear the search. The second must restore the filtered list
with the unread reminder intact. Later, it disconnects the router again,
queues two replies and reviews both locally. Adding the shared text as
a third draft must clear the previous passphrase and consent. After
confirmation and restart, the queue must contain all three replies in
order. **Receive only in 2 chats** must select both inboxes with a
blank address. **Use matching inbox router** must fill the saved
address and clear the previous passphrase and consent.

With `--lab-router --share-multiple` in the foreground, the router stays
reachable while the contact is offline. The first send can reach the
contact on restart. Check for exactly one copy there before the phone
uses **Receive only**. That check should confirm the earlier send and
leave one draft pending. Only **Check inbox** should send the draft.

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
The driver opens **Link device** and sends an Enter key event to check
that focus moves to confirmation before the phone requests approval.
After a forced restart, **Reopen update QR** must show the original
request with one passphrase entry and keep messages hidden. Closing
the panel must clear the code and QR. **Continue pending update** must
then recover the same request before the desktop approves the transfer.
Add `--camera` to decode the desktop router invitation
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

Universal Android Test APK `67aef4b5e6b0` passed this check with
`--camera` on the GrapheneOS 17 x86-64 emulator (build `2026122100`).
Both recovery paths returned the original request after restart. Both
chats resumed, the newer name survived the delayed import and the phone
read all three pages with the router disconnected after sync. The
installed scanner used injected QR images for the 16-part update and
router invitation. The Linux clients (`87605a8`) and router shared one
Ubuntu VM over ADB reverse. Physical ARM64, optical scanning and delivery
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

Use `--recover-private-setup --lab-router "$PIN_FILE"` with the required
serial, SDK and matching Lab APK to check a linked Android phone with
a Linux original and two Linux contacts. Keep the private router running.
The phone requests two one-day inboxes without importing history, then
stays stopped for the 15-minute approval window. After a cold start it
renews both requests privately. A second restart checks that both codes
can be recovered from **Pending inbox renewals**. The original approves
each request and closes. Each contact must start its own inbox, send a
text and receive only its own reply once. Allow about 20 minutes.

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
The driver starts with **Review inboxes for new texts**, verifies both
IDs and checks that the history address needs an explicit choice.
It changes to **Check inbox**, adds the chat with the draft and checks
that the warning identifies only that chat and hides its text. **Switch
to Receive only** must keep both IDs and clear the previous consent
and passphrase. Neither contact should see the draft.
The driver disconnects the router again to read and edit the draft.
**Review send** must show only the revised text. The driver taps
**Keep queued**, reopens the queue with the matching history router
and adds a second reply, all offline in the same sign-in. It taps
**View queued replies** directly after saving the follow-up. It clears
the address and reads the queue locally. **Review send with matching
history router** must restore the approved address and show both
replies in order with fresh consent and no additional chats or
history sync. After reconnecting, the driver
confirms **Send reviewed replies**. The contact and the reopened
original desktop must receive both texts once, in order, in the right
chat. Neither may receive the discarded wording.
**Renew 2 inboxes** must deliver one request per chat. This check stops
before approving those requests.

Android Test `9b69f934c1d2` and the matching Linux client passed
`--history-inboxes` on the GrapheneOS 17 x86-64 emulator with ADB
reverse. The original app was closed for the two-chat receive and
reply. Both contacts stayed online. The original app caught up in order
with no duplicates, and both renewal requests arrived. The router and
Linux clients shared one Ubuntu guest. ARM64 was build-verified only.

Android Test `a51459649a1d` passed the earlier two-chat check on the
GrapheneOS 17 x86-64 emulator with Linux clients and a router from
`989db4bbb319` on one Ubuntu guest. The phone reopened the queue
offline with the address blank and offered the matching history
router. The contact and original account each received both revised
replies once, in order. The second contact received neither.

Add `--interrupt-send` to `--history-inboxes` to interrupt a send after
the router accepts the first of two replies. With the contact offline,
the phone must show one reply awaiting a receipt and one unsent draft.
The driver restarts the same router. When the contact comes back,
only the first reply should arrive. A receive-only check must confirm
that reply and keep the second draft on the phone. **Review send** must
show only the remaining draft and require fresh consent. After sending
it, the contact and original desktop must each show both replies once,
in order.

Without `--switch-saved-routers`, the driver also saves the inbox
address before the interruption. After a cold restart offline, it
previews **Renew and keep unsent replies**, changes the duration and
leaves without requesting renewal. After the interruption it restarts
offline again. **Review retry with saved router** must warn that the
first reply may have arrived. The driver chooses **Keep queued** and
then **Check for receipt · Receive only**. It removes the saved inbox
address after delivery to check renewal via the history router.

Universal Android Test and Linux `b6b18cbe79cc` passed this check on
the GrapheneOS 17 x86-64 emulator (build `2026122100`). The Linux apps
and private router shared an Ubuntu guest. This run previewed renewal
and cancelled the retry. It collected the first receipt before sending
the second reply. The ARM64 library passed the inventory check only.

Add `--switch-saved-routers` to `--history-inboxes` to change shortcuts
while the draft is still queued. Without reopening the link, the phone
saves both inbox routers and forgets one history address. The original
desktop returns to send a text. The phone uses **Use matching inbox
router** to sync both chats, saves both history addresses, then forgets
both inbox addresses. After the desktop closes again, the phone must
receive through **Use matching history router** without a duplicate or
an outgoing draft. Each action requires fresh confirmation.

Add `--camera` to those two options to check **Find a saved conversation**
in the same session. Before the inbox approvals, the original desktop
generates a two-contact QR. With that desktop closed, the driver opens
the rear camera preview and supplies the QR image to the app’s decoder.
The phone must find exactly those two IDs, review both inboxes and
receive without sending the draft. After the desktop returns, the
driver enters both IDs in search and reviews both shared histories.
The final inbox check still uses the saved history router.

Android Test `6f81e8d73696` completed both search reviews on stock
Android 15 x86-64 with WebView 124 and ADB reverse. The emulator decoded
the supplied group image and selected both saved chats. The inbox
check and history sync left the draft queued. After the phone user
confirmed sending, the desktop recovered both chats without duplicates
and received both renewal requests. This check used two already approved
inboxes and did not exercise optical capture.

With both options, the driver uses **Recheck 1 inbox · Receive only**
directly after the interruption. This passed on the GrapheneOS 17 emulator (build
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

Use `--share-multiple --review-expiry` to keep the app open through
the same deadline. The driver adds one unsent draft behind a reply
awaiting a receipt, then edits that draft. The first Android Back press
must clear the passphrase and consent and ask before discarding changes.
The second must return to the edit. The driver enters the passphrase
again and leaves the edit unsubmitted.

During the last five minutes, the warning must count just the unsent
draft, identify the contact and keep both texts and the edit private.
At expiry, the warning, preview, edit, passphrase, consent and retry
controls must clear. After a forced restart, **Delivery unknown** must
still identify the unconfirmed reply. Choose one expiry mode per run.

Universal Test APK `65f5a13bce9e` passed `--share-multiple`
`--routed-approval --review-expiry` on the GrapheneOS 17 x86-64 emulator
(build `2026122100`). Android Back preserved the edit and cleared consent.
The five-minute warning counted one draft and showed no message text.
The editor cleared at the real deadline. The delivery warning survived
a restart and an unrelated history sync. Signed revocation locked the
phone across another restart. The Linux clients (`87605a8`) and router
shared one Ubuntu VM with ADB reverse. ARM64 packaging passed. Physical
phone testing remains open.

On the Android 17 GrapheneOS emulator the x86-64 debug APK from
`dc46682e9681` passed `--expire-reply` over ADB reverse. The app stayed
stopped through the real 15-minute deadline. After restart the warning
showed one contact, no reply text and no retry. History sync left the
warning in place. The signed revocation cleared the shortcuts and
locked the link across another restart. This run renewed the first
inbox immediately and did not test a full day offline.

Use `--share-multiple --camera --notice-qr` to check private notices
with two chats on the standard test build. Use a matching Linux client
for the original account and both contacts. Run this separately from
routed renewal, background checks and expiry tests.

1. After the first contact accepts a renewal, discard the first
   confirmation and request the same confirmation again. With the
   original app stopped, reopen the linked phone. Scan the confirmation
   into **Finish renewal**. Verify the exact code, fresh consent, a
   new incoming text and one reply.
2. Stop delivery on the second contact’s desktop. Scan the stop notice
   into the first chat and verify that the vault rejects it. Choose
   the second chat, scan again and explicitly confirm the stop.
3. Restart the phone. Verify that the second chat still shows saved
   messages and the first can still send. Revoke the link from the
   original account and confirm the phone locks.

The driver opens the Android camera preview and supplies desktop images
to the decoder. The expected codes are only used for comparison. The
driver never pastes a fallback code into either scanned field.

Android Test and Linux client `67552d1f647a` passed this run on one
GrapheneOS 17 x86-64 emulator with ADB reverse. The phone renewed the
first inbox, received a text and replied while the original app was off.
It rejected the second chat’s stop notice in the first chat. After
applying it to the second chat and restarting, the phone kept both saved
conversations and offered replies only in the first. The original
caught up without duplicates and revoked the link. Optical capture
and two independent physical phones still need verification.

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
With Android Test `1ad38e869a41`, **Review inboxes for new
texts** must list the other chat as ready and the renewing chat under
**Review 1 confirmation**. Check that selecting the confirmation leaves
the other chat unselected and requires a fresh passphrase and consent.
Confirm that the renewed inbox shows the new deadline, that the reply
remains editable until the next check and that the intended contact
and original desktop each receive one copy.

To renew both inboxes together, add `--group-renewal` to
`--share-multiple --routed-approval`. Use separate runs for missed
signals and short expiry. The group run checks the following steps.

1. With the loopback build, open **Set up shared history** after linking.
   Sync one chat and save its history address. Choose **Set up 2 inboxes**
   in the directory. The router field should stay blank until you choose
   **Use matching history router**. Verify both IDs and check that the
   selection cleared the passphrase and consent. Return to history sync
   without sending requests.

   With `--lab-router`, request two chats while confirming the link. Import
   them in the same session and tap **Use lab router** on the sync form.
   The driver checks the full pin, both chat selections and that the
   passphrase, consent and save options are still empty.

   In both builds, explicitly save the common history router when
   syncing both chats. After syncing, choose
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
   and mark its new text once. On the loopback build the driver launches
   through Android’s plain-text share receiver. Choose **Reply in this
   chat** and tap **Add to draft** with the router disconnected. Check
   that the text appears in the intended conversation and that the
   passphrase and consent clear. Confirm the draft, reconnect and verify
   one copy on the other devices.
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

To exercise the same approvals from **Find a saved conversation** on
the standard test APK, use `--share-multiple --routed-approval
--group-renewal --search-setup`. Add `--full-day` to request the longer
renewal period. This changes the grant duration without waiting a day.
Run camera and Lab checks separately.

In steps 1, 2 and 4, search for both full IDs and select both chats
under **Set up inboxes for shared chats**, **Wait for inbox setup**,
**Renew through original device** and **Check renewal confirmations**
in turn. Each review should show only those IDs with the passphrase
and consent cleared. After reopening, choose the matching history
router for setup and check that the wait option stays selected. For
renewal, explicitly choose the saved router before confirming.

With `--camera` on the loopback group run, select **15 minutes + share
linked replies** on the phone, the original desktop and both contact
desktops during setup. In step 4, review the saved shortcut, then forget
both inbox and history addresses before requesting renewal. Restart the
app and select **Review renewal for 2 chats**. Check that the address is
blank and both chats appear under **Stop sharing**. Select **24 hours**
and tap **Keep sharing for 24 hours**. Verify that the passphrase and
consent clear. Enter the router once and check that sharing is still
selected. Choose the same duration with sharing for each approval.

After another restart, **Requested together** must show both chats
without an address. The driver opens the camera and supplies the desktop
invitation image to the QR decoder. Check both IDs and the router, then
confirm receiving and saving. Reopen the link and verify that each chat
still allows linked reply sharing.

On the GrapheneOS 17 x86-64 emulator, universal Test `8441f4d8b47a`
saved one chat’s history address. For two chats, the router field
stayed blank until **Use matching history router** was selected.
The phone cleared the earlier passphrase and consent, kept both
contacts selected and required a new review. After both chats saved
the address, the phone filled it in for review.

The same APK passed this loopback run with `--camera` on emulator
build `2026122100`. The offline
reply reached the contact and original desktop once. After the phone
forgot all addresses and restarted, **Keep sharing for 24 hours** cleared
the earlier consent. Both renewed inboxes retained sharing after separate
approvals. Each chat showed one copy of its own new text. Stopping one
inbox and revoking the phone also passed. The Linux clients from
`87605a8` and the router shared one Ubuntu VM with ADB reverse. The
driver supplied QR images to the decoder. Physical ARM64 installation
and optical scanning remain open. The run checked 24-hour grants
without waiting for them to expire.

The GrapheneOS 17 emulator passed the direct group run with lab APK
`e5691fa9ec7c` and the existing Linux test clients on one Ubuntu VM.
The first confirmation requested both chats. A real WebView tap selected
the private router and left consent unchecked. Both chats synced and
opened for inbox setup without another sign-in. The contact received
the earlier reply once before the phone checked for its receipt. The
second draft stayed on the phone until approved. Renewal, stopping
one inbox and link revocation held through restarts. ADB controlled the
driver over a local socket. Message traffic went directly to the router.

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
   Use a new disposable directory and a private IPv4 address with a
   fixed port. Choose the router mode **before building the APK**.

   - For `--background-inbox`, follow the [managed router startup instructions](#check-linked-inboxes-while-the-app-is-closed).
     Check that the running router has `--managed-router` and
     `--allow-mailbox-copies`. A foreground check can succeed even
     when the router refuses background copies.
   - For foreground tests only, start
     `target/debug/wbgd --data-dir "$ROUTER_DIR" --relay --listen-addr "$PRIVATE_ADDR"`
     on the test host.

   Leave the selected router running.
2. Save only the router’s public pin in a private file. Set `PIN_FILE` to
   a new file outside the checkout. Do not copy daemon status into logs.

   ```sh
   umask 077
   target/debug/wbg --data-dir "$ROUTER_DIR" status |
     python3 -c 'import json,sys; print(json.load(sys.stdin)["relay_peer_spec"])' > "$PIN_FILE"
   python3 clients/wobbegong-android/build.py --abi x86_64 --lab-router "$PIN_FILE"
   ```

3. Set `TEST_APK` to the resulting `wobbegong-android-lab-…` APK.
   The driver also accepts the [universal Lab APK](#use-a-private-router-on-an-arm64-test-phone)
   built with the same pin. Both install as **Wobbegong Lab** in their
   own Android sandbox. Earlier x86-64 Lab builds used the Test package.
   Rebuild those APKs before running this driver. Start with a fresh
   Lab profile and link it from the original device.
   Run the same test command with `--lab-router "$PIN_FILE"`. The fixture
   checks the pin digest in the APK and refuses existing ADB TCP mappings.
   ADB controls the test driver over a separate local socket. The linked
   app connects directly to the router for message and history traffic.
   To check the first sign-in through two inbox approvals, use the
   foreground run with `--lab-router "$PIN_FILE" --share-multiple
   --routed-approval --group-renewal`. The driver taps **Use lab router**
   in the WebView without typing the address or injecting a click.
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
   foreground check.

   Add `--background-reviewed-reply` to the single-chat run to save
   the renewed reply locally first. Without `--camera` or
   `--routed-approval`, the earlier exchange also checks a late receipt.
   The phone restarts with one submitted reply and a later draft.
   The queue, directory and saved chat must offer a receive-only review
   without a saved address. The contact receives the first reply before
   the phone confirms the check. The summary must leave the chat closed
   and the draft queued until a separate send.

   Without `--camera`, the driver restarts
   the phone app and reviews both inboxes at sign-in. It chooses
   **Wait for texts** and then **Write a message** for one chat.
   Queuing the draft must clear the suggested router and consent.
   After another restart, the driver opens **Review send with lab router**,
   chooses **Keep queued** and checks the same draft locally before
   reviewing the send again. The camera run uses the scanned router
   and **Review send**. Requesting a background check must clear the
   previous passphrase and consent. The driver confirms the send
   again and waits for verified delivery before
   accepting the Android prompt. With `--detached-check`, the driver
   exits before the contact sends the next text. The phone must get
   an alert, open the text offline, and reconnect without duplicates.

   To test four texts in the same locked chat, add
   `--four-texts --detached-check --full-day` to the single-chat run.
   Use matching updated clients. After the driver detaches, the contact
   sends four texts before the first scheduled check. The phone must
   show all four once in order with Wi-Fi off and after reconnecting.
   The same check runs on the reopened desktop. Run `--repeat-check`
   separately to test Android’s next scheduled interval.

   Add `--routed-approval` to check first inbox setup and renewal before
   the scheduled delivery. Add `--share-multiple` to the background
   trial to queue a reply and schedule two inboxes with **Receive only**.
   When scheduling both inboxes, the driver types a draft with the
   address blank, then taps **Use lab router**. The app must keep the draft and
   clear the passphrase and consent. **Queue for next check** must
   clear the address before the driver confirms the local save.

   The two-chat trial asks Android to continue checking other inboxes
   after a lost response. In the ordinary run, the driver opens both
   saved chats offline, checks that using the saved router clears
   consent and edits the draft without an address. **Review receive
   only** must still list both inboxes. Both senders should have a
   pending copy. After Wi-Fi returns, the driver confirms the review.
   Both senders’ queues must clear before an ordinary inbox check or
   restart of the original app. The driver verifies the edited draft is
   still queued, removes it and checks both chats for duplicates and
   misplaced messages. Neither draft version should reach either sender
   or the original app.

   To check delivery after charging on a local disposable emulator,
   add `--charge-before-check --share-multiple --routed-approval
   --group-renewal --full-day --detached-check` to the base background
   command. Start with normal battery reporting. Both inboxes need long
   approvals so they can outlast the first scheduling window.

   The driver simulates 5% battery before **Close and check**, verifies
   that Android requires enough power, then detaches. Both contacts
   send a text. After 25 seconds the job should still be waiting with
   no alert. The driver restores normal power and lets Android run the
   job without forcing it. Allow up to 16 minutes for the alert.
   With Wi-Fi off, open both saved chats and edit a queued draft.
   Use **Choose which inboxes to check** to select the second contact.
   After reconnecting, confirm **Receive only**. Only that sender’s
   queue should clear. Check the remaining chat separately and verify
   the draft stays on the phone.

   To check partial delivery, use `--share-multiple --detached-check
   --expect-lost-response` with the base background command. This
   option checks the outcome. It requires a disposable test router
   that closes the first background copy connection after preparing
   its verified reply and before writing it. It must answer the next
   request normally. The app and driver do not change router behavior.
   The driver expects one private alert, one readable offline copy
   and a separate review for the other chat. **Review both lists** must
   prepare one receive-only check. Both senders must see their queues
   clear while the phone keeps its draft. Check both timelines for
   missing, duplicate or misplaced messages.

   To test another scheduled check after the lost response, add
   `--repeat-check --routed-approval --group-renewal --full-day` to
   that run. Approve both inboxes for 24 hours plus 15 minutes so
   neither expires while Android waits. Allow up to 46 minutes after
   the first alert. Both contacts send another text during this wait.
   If Android reports a rejected start, the driver checks for the
   one-time warning offline and fails with a fixed stage name.
   A rejected start cannot count as a successful delivery. The driver
   arms the activity monitor before disconnecting. The host waits for
   Android to report no default network, then taps the generic alert.
   This lets Android wake a frozen app. The driver confirms the phone
   is still offline before unlocking.
   With Wi-Fi off, only the uninterrupted chat should contain its
   two new texts, once each in order. Reconnect and confirm **Review
   both lists**. Check that each phone and desktop conversation has
   both of its own texts and neither of the other chat’s texts.

   To test recovery, add `--share-multiple --detached-check
   --interrupt-background` to the base background command. This run
   needs an emulator that starts the expedited job during the initial
   20-second delay. The phone sends to two offline contacts. After a
   restart, **Review receipt check for 2 chats** must select both.
   Both contacts reopen before the phone collects their receipts.
   Another draft stays queued until a separate send confirmation.

   Later, the driver detaches and times out only the running Wobbegong
   job through Android’s job scheduler. Both contacts send a new text.
   The app process must survive without an alert or a sealed copy.
   On unlock, **Review for missed texts** must offer the two inboxes
   without reusing consent. One confirmed **Receive only** check must
   clear both senders’ queues and leave a held draft on the phone.
   The driver then checks catch-up and revocation.

   Add `--background-second-only` to the ordinary two-chat run.
   With `--routed-approval` and separate renewals, the current driver
   first reviews the short approval warning for one chat. It switches
   to both chats and confirms a fresh 30-second **Receive only** wait
   before either approval is renewed. Use a matching Lab build.

   For the selective check, the driver removes saved inbox addresses,
   queues a reply and restarts the app.
   On builds with the sign-in shortcut, the driver opens **Review
   background checks** directly. It checks the selection against both
   full contact IDs under **Saved inboxes**. Earlier builds use
   **Review lab background checks** there. Both paths must select
   the built-in router without reusing consent. The driver
   keeps both inboxes in the foreground check and selects only the
   second for background checks. It saves the address during this check
   for the offline recall test. It verifies that changing the selection
   clears consent and the Android prompt covers one inbox. Both contacts
   send while the app is closed. With Wi-Fi off, only the second chat
   should have its new text. The driver opens the first chat offline to
   check that its earlier messages are still readable. On reconnection,
   both chats should show their own new text once. The original desktop
   then reopens and checks the two conversations separately.

   With `--detached-check`, Android can report that the activity
   started while it still shows the loading screen. Before scheduling,
   the driver waits for the WebView to appear before sending the app
   to Home and attaching instrumentation. A `detached_webview` failure
   means the driver could not confirm readiness within 30 seconds.
   The app keeps its background permission in memory while the driver
   detaches. The driver must reconnect to the same process to collect
   the result. After collection, a cold restart launches the app once
   under instrumentation.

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
   `am instrument --no-restart`. The driver supplies that flag to
   Android automatically. Leave it out of the emulator launch command.
   The driver exits after the activity closes. The host checks that
   the same process is alive and watches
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
   This emulator scenario exercises two texts across separate checks.
   Use `--four-texts` separately for four texts in a single check.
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
   router is reachable over Wi-Fi. Before installation, the background
   test checks for a Wi-Fi route to the pinned address. An enabled
   radio alone does not guarantee a connection.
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

Android Test `b89b5fbe7c51` ran in two isolated profiles on one stock
Android 15 x86-64 emulator (build `AE3A.240806.019`, WebView 124).
The installed APK matched the digest above. The owner selected two
chats for one QR. After restarting, the linked app recovered both
pending requests from the same QR. When the owner had already approved
one chat, the app required a fresh review of just the other chat.

With the owner app stopped, each Linux contact accepted separately
and received one reply in the correct chat. The owner reopened both
chats without duplicates and revoked the device. Both contacts removed
it as a delivery destination. This run used an ADB router connection
and supplied QR images after opening the camera. Physical ARM64,
optical scanning and independent delivery remain open.

On stock Android 15 x86-64 (build `AE3A.240806.019`, WebView 124), the
original phone approved a Linux link in Test `b5b0aa81d416`. After a
force-stop and an in-place update to `d55732540a10`, the same vault
opened with its pending approval. Both installed APK digests matched
the table above. The driver supplied the Linux device ID image after
the camera opened. **Find a device** found the record without starting
another approval. Linux linked with the recovered code, imported the
signed device list and honored revocation. This run used an unexpired
request. Physical scanning and ARM64 execution remain open.

Universal Android Test `b5b0aa81d416` ran on the stock Android 15
x86-64 emulator (build `AE3A.240806.019`, WebView 124). The installed
APK matched the digest above. Both engines contained the expected
interface and source revision. ARM64 execution remains open.

With the original vault locked, the tester tapped **Set up QR scanning**,
denied camera permission, then tapped again and granted permission while
using the app. Both choices returned to the locked vault with an empty
passphrase field. On the next launch the setup button was gone.

In the [original phone check](#approve-a-new-device-from-an-android-phone),
the driver discarded the first approval and force-stopped the app.
Linux linked using only the recovered approval and the separate account
ID. Linux imported its ID from the signed device list without creating an
original vault, then locked the link on receiving the phone’s revocation.
The scanner used supplied QR images after the emulator camera opened.
Physical camera capture remains open.

Universal Android Test `b5b3991be409` ran on stock Android 15 x86-64
(build `AE3A.240806.019`, WebView 124). The installed APK matched the
digest above. Both packaged native engines matched the source revision
and bundled interface. Only the x86-64 engine ran on the emulator.

In the five-chat check, the phone app restarted after requesting the
third inbox. With router forwarding off it showed the two active chats
together and the third separately. After approval, the phone checked
only the third inbox and offered all three for review. No address was
saved. Two more approvals gave the phone a group of four and one
remaining chat.

With the original app closed, the phone recovered an interrupted
receive. After another restart with forwarding disabled, the driver
found the chat with a queued draft by ID in ordinary search. **Read
oldest update** kept the text hidden until the driver entered the
phone passphrase and tapped **Read new texts**. The phone showed each
chat’s expected incoming text once. Later it sent only the selected
queue. Desktop catch-up and revocation after reopening passed.

The `--receive-groups` run used ADB forwarding on a single Ubuntu guest.
The host stayed on. Physical ARM64, independent delivery and collecting
grouped confirmations after the old grants expire still need device checks.

Universal Android Test `f6062b771c66` passed a focused three-chat check
on stock Android 15 x86-64 (build `AE3A.240806.019`, WebView 124).
The installed APK matched the digest above. Both native engines matched
the source revision and bundled interface. ARM64 execution remains open.

With the original Linux app closed, the phone selected **Queue for next
check** before entering a one-time address. It received a text beside
the new draft, saved the draft offline and restarted. While editing
the saved reply, it received a second text through a one-time address
and saved the edit offline. The contact and reopened original each saw
both incoming texts once. Neither saw either version of the draft.

After another restart, the driver advanced only the WebView clock to
show the five-minute reminder. The draft stayed separate. The phone
generated distinct private renewal requests for the other two chats,
each with four QR parts. The check stopped before renewed approvals.
Revocation held after reopening. This run used ADB forwarding and a
single test host. It did not measure real expiry or independent delivery.

In a fresh account on the same emulator, **Account and Vault → Mailbox
notifications → Settings** opened Android’s notification settings for
Wobbegong Test while permission was off. The app and Android’s job
scheduler both reported no mailbox job. The muted-channel shortcut and
linked Lab prompt still need checks in their installed builds.

Universal Android Test `7038ead7b4ae` passed `--receive-groups --camera`
on the GrapheneOS 17 x86-64 emulator (build `2026122100`).
Its installed digest matched the APK
above. Both native engines contained the expected source revision and
interface. ARM64 execution still needs a physical device.

With the original Linux app closed, the linked phone scanned a router
while writing its first reply. It checked the quiet inbox with **Queue
for next check** selected. The router field stayed blank and queuing
still required confirmation. After switching back to live delivery,
the phone received the first text beside the draft. The contact
received the reply only after a separate confirmation.

The phone recovered from an interrupted check across five inboxes,
reopened chats offline and sent only the selected queue. The reopened
desktop showed each expected message once in the right chat. Held
drafts stayed private. The phone remained revoked after reopening.
The emulator used injected QR images and ADB forwarding. Physical
scanning and independent delivery remain open.

Universal Android Test `318d98490ccd` passed `--receive-groups` on a stock Android 15
x86-64 emulator (`AE3A.240806.019`). The installed digest matched
the APK above. The test signer matched `8f8de9042d38`. Both native
engines contained the expected source revision and interface.

With the original Linux app closed, the linked phone recovered an
interrupted check and reopened five chats offline. A default unlock
after a failed queue review kept the draft hidden. With the router
reconnected, the phone received separate texts while editing a queued
reply and writing a follow-up. The app kept the original reply and
the new draft visible, and each check required fresh consent. Saving
the edit and canceling the follow-up left one edited reply queued.

Only the separately confirmed queue reached its contact. The reopened
desktop showed each incoming text once in the right chat. Neither the
contact nor the desktop saw the held drafts. The phone applied the
revocation notice and kept the inboxes closed after reopening.

The driver initially timed out on reopening and later during setup.
The full run passed on the same APK after WebView actions and result
polls shared each step’s existing deadline. Both router addresses used
ADB reverse on one Linux guest. ARM64 execution and independent
physical delivery remain open.

On stock Android 15 x86-64 (`AE3A.240806.019`), universal Android
Test `8f8de9042d38` passed setup using the entry fields instead of
the camera. The linked phone requested two shared inboxes and a third
private inbox. After the Linux owner approved them and closed the app,
the phone reopened the saved link before contact acceptance. **Finish
inbox setup** offered all three together. One wait completed setup.
Each chat received a separate message and delivered a reply. Reopening
both apps showed each message once in the correct chat, and the
private chat’s earlier text stayed off the phone.

On the same stock emulator, a System UI dialog captured input and
the camera later exceeded the driver’s ten-second preview wait.
After Android recovered and the driver allowed 30 seconds for a
frame, the installed app scanned the approval, separate account ID,
encrypted copies and three contact IDs. It requested two shared
inboxes and one private inbox from that last scan. With the original
app closed, one wait completed setup and each chat passed two-way
delivery. Both apps reopened with one copy of each text in the
correct chat. These checks used a live preview with supplied QR
images, ADB reverse and one Linux guest. The installed version and
APK digest matched the GrapheneOS run below.

Universal Android Test `8f8de9042d38` passed the
[three-chat setup](#use-one-scan-for-shared-and-private-chats) on a
GrapheneOS 17 x86-64 emulator (`CP4A.261205.010`). The installed
APK matched the digest above. A Linux owner shared history for two
chats. The linked phone scanned all three IDs, requested the two
shared inboxes together and used **Review remaining IDs** to request
the third privately. The owner approved each and exited before the
contacts accepted. One receive-only wait finished all three inboxes.

The phone received a separate text and delivered a reply in each
chat while the original app was closed. The third chat’s earlier text
stayed private. After reopening the phone, another receive found no
new texts. Each pair of messages appeared once in its own chat on
both the phone and the reopened desktop. The desktop identified
the linked replies. This used supplied QR images with camera preview,
ADB reverse, a disposable router and Linux test accounts. The ARM64
engine was checked in the package only.

Universal Android Test `464285be7c71` passed a three-contact setup
check on stock Android 15 x86-64 (`AE3A.240806.019`). The installed
version and file digest matched the built APK. After importing shared
history for two chats, the phone reopened the link and scanned a single
QR for three contacts from the Linux owner’s **Set up more chats** list.
It reviewed the third ID privately, switched to the two shared chats
and changed the selection again without rescanning. The phone cleared
the passphrase, router and confirmation before the next review.

Only the two shared requests reached the owner. After approving each
separately, the desktop listed only the third chat for setup. This
check stopped before contact acceptance. It used a disposable Android
emulator, supplied QR images, ADB reverse and one Linux guest. The
first run timed out at startup. **Try again** opened the sign-in screen
in a separate check. The full setup check passed with more CPU time
allocated to the emulator.

A disposable x86-64 build paired the same verified engine with the
updated Java startup timer. On the slower emulator, the same engine
process stayed alive past 15 seconds and the **Link device** and
**New account** controls appeared without a retry. Going Home stopped
the engine. This timer change is not in the universal APK above.

Universal Android Test `d412391998a3` passed a mixed-contact check on
stock Android 15 x86-64 (build `AE3A.240806.019`). A linked phone copied
one contact without texts, restarted, entered a second ID and chose
**Include saved contacts**. With the router disconnected, it created
two requests and recovered both private codes after another restart.
The original desktop approved each request separately and each contact
accepted. After the original app stopped and the phone restarted, each
chat showed its own new text once and its contact received one reply.
Neither chat displayed the earlier test text or the other chat’s text.

On GrapheneOS 17 x86-64 (build `2026122100`), the same APK scanned a
Linux desktop’s approval and account ID separately. After copying one
name without texts and restarting, the phone scanned a QR listing a
new ID first and the saved ID second. Neither was preselected. **Change
contacts** cleared the router, passphrase and consent without another
scan. A separate router QR led to two private requests. With both still
pending, the phone scanned the signed revocation. Reopening the link
kept inboxes and history inaccessible.

Both installations matched the APK version and digest. Both native
libraries matched the source and UI. Stock Android used a longer driver
startup wait and ADB reverse on one Linux guest. On GrapheneOS the
driver opened the camera preview and supplied desktop QR images to
the decoder. The router mapping was removed during the mixed request
and revocation checks. Physical ARM64, optical scans and independent
delivery remain open.

Universal Android Test `289913bb4d05` passed `--receive-groups` on a
stock Android 15 x86-64 emulator (build `AE3A.240806.019`, WebView 124).
With the original desktop app closed, the phone recovered an interrupted
receive, found each chat’s text once offline and sent only the chosen
queued reply. After restart, it checked two chats and offered the other
three under **Unchecked since sign-in**. Each group used its own saved
address and fresh consent. One draft stayed queued. The desktop caught
up without duplicates and the phone enforced revocation after reopening.
Both addresses reached one router via ADB reverse on the same Ubuntu
guest. The installed digest matched the APK. Both libraries matched the
source and UI. ARM64 execution and independent physical hosts remain open.

Universal Android Test `cea2bf3d0c7e` passed the five-inbox run with
`--receive-groups --camera` on GrapheneOS 17 x86-64, build `2026122100`.
After an offline restart, **Write a message** opened first setup.
Scanning another ID left the chat closed. The phone checked the
first route again before grouping the inboxes. With the desktop
closed, the phone kept a draft and scanned router through a quiet
check and the first incoming text. The contact received the reply
once after confirmation. The phone recovered from an interrupted
receive, found a held draft through search and sent only the selected
queue. Desktop catch-up and revocation passed. The test used ADB
reverse, desktop QR images and one Ubuntu guest for the Linux apps
and router. The installed APK matched the local file. Both native
libraries matched the committed source and UI. ARM64 execution and
physical camera capture remain open.

Universal Android Test `21c48a5416ac` passed the [five-inbox check](#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
on GrapheneOS 17 x86-64, build `2026122100`. With the original app
closed, the phone canceled a preview, recovered from an interrupted
receive and sent a message using a saved address. After another offline
restart it showed two pending chats. The tester chose the chat without
a saved address, entered the router manually and confirmed after
reconnecting. That contact received one reply. The other draft stayed
queued. The desktop caught up once in the correct chats. Revocation
held on reopen. Linux clients `58a28f6` and the router shared one Ubuntu
guest with ADB reverse. The APK included both ARM64 and x86-64 engines.
The new QR paths used simulated camera results in browser checks.
Physical scanning and delivery on ARM64 remain open.

Android Test `968220464de0` passed the extended [five-inbox check](#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
on the GrapheneOS 17 x86-64 emulator. With the original app closed,
the phone recovered from an interrupted receive and showed one new
text in each chat after restarting offline. **Write a message** offered
four contacts and excluded the chat with the unsent draft. The driver
selected a different recipient offline and confirmed after reconnecting.
That contact received the reply once before the desktop reopened.
Desktop catch-up showed the reply once in the correct chat. The draft
stayed on the phone. Revocation held after reopening. ADB reverse
connected the emulator to a test router on the Linux host.

On the GrapheneOS 17 x86-64 emulator, Lab `28b44dd0370b` connected
directly over Wi-Fi to a private router on the desktop host. With
the original app closed, the phone restarted with five approved
inboxes and a draft. **Review background checks** opened the picker.
The phone checked the first and fifth inboxes immediately. Android
approved one of those two for background checks. Both contacts sent
new texts. With Wi-Fi and mobile data off, only the approved chat
showed its new text. The other still showed its earlier text.
After Wi-Fi returned, the phone caught up without sending the draft.
The driver checked the draft in the queue and removed it. The phone
and reopened desktop each showed both new texts once in the right
chats. Revocation held after reopening. Recovery after a partial
failure has only been checked with simulated responses.

On the stock Android 15 x86-64 emulator, Lab `d613666a30cc` received
texts from two contacts after simulated charging. The original desktop
was closed and the driver had detached. With 5% battery, the job was
still waiting 25 seconds after the contacts sent their texts. Android
posted a generic alert 31 and 32 seconds into the two observation
periods, about six to seven seconds after power returned.
Both chats opened with Wi-Fi and mobile data off. The phone edited a
draft offline and selected only the second inbox. After reconnection,
**Receive only** cleared only the second sender’s queue. A separate
check cleared the first. The draft stayed queued until removed. The
desktop caught up once in each chat. The emulator, Linux clients and
pinned router shared one disposable host. Messages used Wi-Fi without
ADB port forwarding. The runs used one-day approvals and lasted
under 20 minutes each.

Both runs on `d613666a30cc` stopped at the final reopen check. After
one contact stopped delivery, the driver launched the app, sent it
to Home and launched it again. Android reported a focus timeout.
The driver now skips that extra launch after collecting the alert.

On the same stock emulator, Lab `7a07fab24748` passed the full
`--charge-before-check` scenario with the updated driver. Android
posted the alert 31 seconds into observation. The phone opened both
texts offline, returned the receipts separately and kept the edited
draft queued. The desktop caught up once per chat. After one contact
stopped delivery, the cold restart completed without a focus timeout.
Sync locked both chats. The phone applied the signed revocation,
reopened the link and confirmed both chats stayed inaccessible.
This checks the emulator workflow. The exact cause of the earlier
Android timeout remains uncertain.

On the stock Android 15 x86-64 emulator, Lab `35d171108ab9` passed
`--share-multiple --routed-approval --background-inbox --detached-check`.
Choosing the Lab router kept the draft and cleared consent. Queuing it
removed the address. With the desktop app closed and the driver detached,
Android posted a generic alert and saved both sealed copies. With Wi-Fi
and mobile data off, the phone opened both chats and edited the draft.
Both senders still had a pending copy. On reconnection, **Receive only**
returned both receipts and kept the edited reply queued. The driver
removed the draft. Neither version reached a contact or the original
desktop. Both apps showed each text once in its own chat. Revocation
held after reopening. The emulator, Linux clients and managed router
ran on one disposable host. ADB controlled the driver. Messages used
the pinned router over Wi-Fi.

On the stock Android 15 x86-64 emulator, Lab `324339c50d13` passed
`--share-multiple --routed-approval --background-inbox
--background-second-only --detached-check`. The driver reviewed the
short deadline for one inbox and confirmed a fresh foreground wait
for both. After renewal and restart, it selected only the second
inbox for background delivery. Android posted an alert with the driver
detached. With Wi-Fi and mobile data off, only that inbox had its new
text. The held draft could be removed offline without sending it.
Both chats caught up once on the phone and reopened desktop, and
revocation held. The emulator and Linux apps used one disposable host.
ADB controlled the driver. Messages used the pinned router directly.

On the GrapheneOS 17 x86-64 emulator, Android Lab `d7ea45dcab3d`
passed `--share-multiple --routed-approval --background-inbox
--background-second-only` with the Ubuntu experimental router and
Linux binaries from `2f30541d7c9b`. After renewing one inbox beside
a ready chat, the phone restarted with a queued draft and no saved
inbox addresses. **Review background checks** at sign-in selected
both inboxes. Changing the background selection cleared consent.
The phone checked both chats immediately and Android approved only
the second for background delivery. With Wi-Fi and mobile data off,
only the second had its new text. After reconnecting, the phone and
reopened desktop each showed the two texts once in the right chats.
The draft stayed local and revocation held on reopen. ADB controlled
the driver. Messages used direct Wi-Fi to the private router on the
desktop host while the original app was closed.

On the GrapheneOS 17 x86-64 emulator, Android Test `d5d1a9a622b7`
imported two encrypted updates covering five verified chats. After a
cold restart with the router disconnected, the picker kept the first
chat selected while searching for the fifth. After reconnecting, the
phone synced those two chats, then offered the other three for separate
confirmation. A second offline restart showed each chat’s original
text and new text once. Revocation remained in effect after reopening.
This check used a temporary driver, ADB reverse and an unlocked Linux
account on one test host.

In a separate check of the same APK, five contacts approved inboxes
without sharing any history. The original desktop app closed before
the contacts sent their texts. After choosing two inboxes offline,
the phone received their texts, restarted and selected the other
three manually. Each text appeared once in the correct chat after an
offline restart and once on the reopened desktop. An unsent draft
stayed on the phone and revocation held after reopening. This check
also used a temporary driver, one Linux host and ADB reverse.

In the selective setup check, the phone already had five shared
histories. It selected the first and fifth offline. The original
device saw just two inbox requests. After approval, those two contacts
listed the phone as a delivery destination and the other three had no
linked destination. With the original app closed, both new texts
arrived. After restarting offline, the other chats still showed only
their earlier history. Revocation held on reopen. This check used the
same emulator and ADB reverse. Physical ARM64 testing remains open.

On the GrapheneOS 17 x86-64 emulator, a fresh install of Android Test
`1ad38e869a41` passed the two-chat check with `--share-multiple` and
`--routed-approval`. After a cold restart, the phone selected a renewal
confirmation while the other inbox was ready. The queued reply reached
the intended contact once. The original desktop caught up without
duplicates and the phone stayed revoked after reopening. This run used
ADB reverse and one Linux test host. Physical ARM64 delivery remains open.

On the GrapheneOS 17 x86-64 emulator, upgrading from Android Test
`2f30541d7c9b` to `2cfe5f11883b` kept the linked account and opened
locked. With the router disconnected, separate restarts offered first-chat
setup and recovered the same pending transfer request. The phone imported
history, exchanged texts and synced a renamed contact with Linux. A
temporary driver expected the inbox form to stay closed and stopped
at sign-in for renewal. In this build another ready inbox can open
first. Use **Pending inbox renewals** to select a different chat.

In a separate single-inbox check on `2cfe5f11883b`, the linked phone
restarted and checked the renewal at sign-in. With the original app
closed, the phone received a new text and the contact received its
reply once. The original app caught up after reopening. The linked
phone stayed revoked after reopening. Both runs used ADB reverse
and a test router on the Linux host.

On a GrapheneOS 17 x86-64 emulator, Android Test `6f8adc2c2231`
received two shared chats before either had a live inbox. Installing
`2f30541d7c9b` over it kept the link and both chats. The app reopened
locked. After sign-in, **Review setup for 2 chats** showed the expected
IDs and the preview duration. The router and passphrase were blank,
and the consent box was unchecked. Both requests reached the original
after confirmation. The linked phone exchanged messages with the
original app closed. Reply isolation, offline drafts, renewal, desktop
catch-up and revocation after reopening passed. A temporary test
driver waited for the locked screen before backgrounding the app.
The first run timed out during launch without that wait.

This check used ADB reverse and an in-place install with the same
test signer and version code. The trial updater and a physical ARM64
phone still need separate checks.

Lab `3ff17ee08486` passed the two-ID setup with two profiles on the
GrapheneOS 17 x86-64 emulator. The second contact accepted while the
linked app waited. Android offered one inbox for background checks.
With the original app stopped and the linked app closed, a new text
triggered a generic alert. The linked profile read the text offline.
The sender still showed a pending text. After a cold restart,
**Review receive only** cleared the sender’s queue. Replies went to
the right chats, the original caught up once and revocation removed
both destinations. The driver stayed attached and supplied QR images.
Messaging used a private router over Wi-Fi without ADB TCP forwarding.
This run used one emulator and two Linux contacts. Physical phones
and optical QR capture still need testing.

The [installed app check](#test-a-linked-inbox-on-a-disposable-x86-64-emulator)
passed with separate Android users on one GrapheneOS 17 emulator.
In Android Test `9a7c56ad93d1`, the second profile scanned two IDs
together and recovered both requests after restarting. It received
messages in the first chat while the second still awaited acceptance.
With the original app stopped, replies reached the correct contacts.
The original caught up once and revocation removed both destinations.
This check used generated QR images and ADB reverse.
With Android Test `a367d1dd3ca8` and **Set up new messages only**,
the second profile received a new text and saved a private name.
After restarting, it found the name and matching ID and [added a second
chat](#add-another-chat-to-a-linked-phone) by pasting the full ID into
search. The original approved each chat separately under the same device.
With the original app stopped, each reply reached only its intended
contact. Older texts stayed private. The original caught up without
duplicates in both chats. Revocation removed both delivery destinations.
The check used QR images and ADB reverse.
The Lab build `55b8960da984` passed the single-chat flow using a private
router without TCP forwarding. Both profiles selected the built-in
pin without a router QR. The driver supplied the contact and private
request images to the decoder. Physical camera capture remains open.

Android Lab `0ee180b6a470` passed the two-inbox lost response check
with `--repeat-check` on the GrapheneOS 17 x86-64 emulator
(`2026122100`). The original app was closed. The test driver detached
before the first alert, which appeared after 20 seconds. Both contacts
sent another text. Android completed the next check automatically
30 minutes 52 seconds after the first alert and queued another check.
Opening the notification offline showed both texts once in order in
the unaffected chat. Neither new text appeared in the skipped chat.
Both senders still had pending texts. After reconnecting, **Review
both lists** recovered the missing texts and cleared both queues
without sending the draft. Each chat on the phone and desktop had only
its own texts, once each. Revocation passed. ADB controlled the test.
Messaging used direct Wi-Fi. The router and Linux clients shared one
Ubuntu guest. An earlier run completed the second check but timed out
while the test tried to reopen a frozen process from inside the app.

Android Lab `a009ae1d8471` ran the two-inbox lost response check
with `--repeat-check` on the GrapheneOS 17 x86-64 emulator. Shared
history review at sign-in and renewal of both inboxes passed. After
the driver detached, the router withheld one reply. The first alert
appeared after 19 seconds. Android started the next job about 30
minutes later. JobScheduler recorded `onStartJob returned false`
after 22 milliseconds. The app process was still running. The reason
is unknown. This run did not reach offline reading, receipt recovery
or revocation. The driver now reports a rejected start immediately.

Android Lab `aa39c3a6e8f5` passed `--background-inbox --share-multiple
--detached-check --expect-lost-response` on the GrapheneOS 17 x86-64
emulator (build `2026122100`). Only the disposable router was changed
to withhold the first verified copy reply. Android showed a private
alert for the other chat. With Wi-Fi off, only that chat had the new
text. The phone listed the missed chat separately. Both senders still
showed pending delivery. After reconnection, one **Review both lists**
confirmation cleared both queues before the original app reopened.
The draft remained local. Both chats caught up once on the phone and
desktop, and revocation passed. The router and Linux clients shared
one Ubuntu guest. ADB controlled the test. Messages traveled over
direct Wi-Fi. This run covered the first scheduled pass.

Android Lab `0df089f6442e` and matching Linux clients passed
`--background-inbox --background-reviewed-reply --detached-check` on
the GrapheneOS 17 x86-64 emulator. After a restart without a saved
address, the queue, directory and saved chat selected the same chat
and pinned router. The contact received the first reply once while
the original app was closed. A receive-only check confirmed that reply
without opening the chat. The next draft stayed queued until a separate
send. The app received a background alert after the driver detached.
Offline reading, reconnection, desktop catch-up and revocation passed.
ADB controlled the emulator. Messages used Wi-Fi to a private router
on the same Ubuntu guest as the Linux clients.

On the GrapheneOS 17 x86-64 emulator (build `2026122100`), Lab APK
`741941659e27` passed `--background-inbox --share-multiple --detached-check`.
With the original desktop app closed, Android posted an alert 20 seconds
after the driver detached. Both texts opened offline in the right chats.
Both senders still showed pending delivery. After Wi-Fi returned, one
**Review receive only** confirmation cleared both queues. The draft
remained unsent and could be removed. Each chat showed its text once
on the phone and the reopened desktop. Revocation passed.
The phone used a pinned private router without ADB forwarding for
messages. The test enabled the option to continue after a lost response
but did not interrupt the router. Physical phone checks remain open.

On the GrapheneOS 17 x86-64 emulator (build `2026122100`), Lab APK
`5f9cbaa3aeed` and matching Linux clients passed `--four-texts` with
`--background-reviewed-reply --detached-check --full-day`. With the
original desktop closed, the phone sent a reviewed draft. After the
driver detached, the contact sent four texts to that chat. Android
posted a private alert after 19 seconds. With Wi-Fi off, the phone
opened all four once in order. Reconnecting and reopening the desktop
preserved that order without duplicates. Revocation passed.
The app used a pinned private router with no ADB forwarding for
messages. The test used a day approval without waiting a day.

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

On the GrapheneOS 17 emulator, x86-64 Lab APK `5d298d25fcc1`
passed `--share-multiple --background-inbox --detached-check
--interrupt-background` with Linux client `33207f19dde4`. Two
offline contacts each received their own reply once. After restart,
the phone collected both late receipts together and kept a later
draft queued until a separate send. Android then timed out the active
job at the driver’s request. The process survived. Both contacts sent
new texts with the original app closed. **Review for missed texts**
opened both inboxes for confirmation. One receive-only check cleared
both senders’ queues without sending a held draft. Desktop catch-up
and revocation passed. ADB controlled the test and requested the
timeout. Messages used direct Wi-Fi to the private Ubuntu router.
This run did not simulate process death or a dropped router response.

On the GrapheneOS 17 emulator, x86-64 Lab APK `33207f19dde4` and
the matching Ubuntu client passed `--background-reviewed-reply
--detached-check`. With no saved address, sign-in selected both
verified inboxes. Switching to one chat offered the pinned router
for waiting and writing. The phone queued a reply locally, reopened
it after restart and kept it after cancelling the send. The contact
received it once after confirmation. With the original app closed,
the driver exited before the next text arrived. Android posted an
alert and the phone opened the text offline. Reconnection, desktop
catch-up and revocation passed. ADB controlled the test. Messages
used direct Wi-Fi to the private router on the Ubuntu host.

On the GrapheneOS 17 emulator, x86-64 Lab APK `0594c7222029` and
the matching Ubuntu client passed `--background-second-only`. After
a cold restart, **Review lab background checks** listed both full
IDs and supplied the pinned address without a saved inbox router.
Changing the selection cleared the passphrase and consent. The
driver then chose to save the address for offline review. **Receive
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

Connect the test phone and approve USB debugging on it. Run `adb devices`
and find the intended phone or emulator. Wait for its state to show
`device`. Set `ANDROID_SERIAL` to that serial and `TEST_APK` to the path
of the **Wobbegong Test** APK. With `ANDROID_HOME` pointing to the SDK,
check the file and its signing certificate before installing.

```sh
sha256sum "$TEST_APK"
"$ANDROID_HOME/build-tools/35.0.1/apksigner" verify --print-certs "$TEST_APK"
```

For the [listed test build](#link-an-android-phone-to-a-linux-account),
match the file digest to its exact filename. Compare the signer certificate
SHA-256 with a previously trusted test APK from the same builder. Stop if
verification fails or the signer differs. For a first install, confirm the
signer independently with the builder. A local debug build may use a
different test key.

Check the phone’s CPU architecture and install the app. The universal
APK covers both `arm64-v8a` and `x86_64`.

```sh
adb -s "$ANDROID_SERIAL" shell getprop ro.product.cpu.abi
adb -s "$ANDROID_SERIAL" install -r "$TEST_APK"
adb -s "$ANDROID_SERIAL" shell am start -n org.wobbegong.android.test/.MainActivity
```

To check which build is on each phone, open Android **Settings → Apps**,
choose **Wobbegong Test** or **Wobbegong Lab** and look for the version
in **App info**. For the latest APK listed here, look for `test-4b79c17a39e1`.
Builds from source after `2cfe5f11883b` show `test-`
or `lab-` followed by the same 12-character revision as the APK filename.
The suffix `-dirty` means tracked files changed before packaging.
Earlier builds display `0.1.0-internal` for multiple revisions. To check
an older installation against a trusted local Test APK, compare the two
SHA-256 values below. These commands read only the installed package
and the local APK. A matching revision alone cannot establish trust.

```sh
sha256sum "$TEST_APK"
adb -s "$ANDROID_SERIAL" shell 'apk=$(pm path org.wobbegong.android.test) &&
  case "$apk" in package:*/base.apk) sha256sum "${apk#package:}" | cut -d" " -f1 ;; *) exit 1 ;; esac'
```

For an in-place update, use an APK from the same test signer. If
Android reports a signature conflict, leave the installed app and
its data intact. Use a matching build or a separate test profile.
After updating, choose **Saved link** and check the full device ID
and account ID before continuing. If your link is missing, check the
Android user profile and whether you opened **Wobbegong Test** or
**Wobbegong Lab** before creating another request.

Use a test account and test content. On the new phone, choose
**Link device** to [link a desktop account](#try-an-existing-account-on-an-android-phone)
or [pair two Android phones](#use-one-account-on-two-android-phones).
Creating a new account gives this phone a different identity.
After the app locks, use **Saved link** and the phone passphrase.
If a transfer was interrupted, **Reopen update QR** shows the original
request until it expires.
If you see **Saved device link found**, your desktop vault stays on
the desktop. Each linked device has its own key and passphrase.
If you created an independent account on the phone, returning to the app
should show **Vault found on this phone** and require its passphrase again.
At phone widths, the locked screen uses the full width and identifies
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
