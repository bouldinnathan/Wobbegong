# Wobbegong Android trial and test builds

This internal build uses the same Rust engine, SQLCipher vault, and local
client as Wobbegong Secure. It requires Android 8.0 or newer and bundles
native code for ARM64 and x86-64. The app keeps the vault in its private
storage and locks when it leaves the foreground. Its WebView and IPC stay on
loopback. Device recovery, public router discovery, external link previews
and production distribution are outside this build.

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

## Previous test build results

The universal test APK from `dc6a1cf` passed debug-signature verification,
16 KiB ZIP alignment, and checks of the embedded UI and both native engines.
Its APK and CycloneDX inventory checksums matched the generated manifest.
The installed APK on an Android 15 x86-64 emulator with KVM matched the
manifest checksum. The app created a local account through the Android UI.
After backgrounding, the UI showed **Vault files found** and required the
passphrase to reopen the same account. The disposable Android VM's ADB port
timed out from the workstation and the disposable Linux peer.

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
build-verified. Device testing on physical Android and GrapheneOS is pending.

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
