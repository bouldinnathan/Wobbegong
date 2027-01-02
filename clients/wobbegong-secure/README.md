# `clients/wobbegong-secure` — Wobbegong Secure (`WBG0`) Client

Experimental end-to-end encrypted desktop/web client wired to a local `wbgd`
(`crates/wbg-daemon`) endpoint over numeric IPv4 loopback
(`127.0.0.1:<port>`). Use non-sensitive conversations for testing.
Run `wobbegong` on Linux. After unlock, the desktop reconnects to approved
routers. For a new router, enter the host in **Settings → Connections** and
compare its fingerprint with the operator before trusting it. The default
port is TCP 19410. Run `wobbegong --offline` to skip discovery, automatic
connections and the startup update check.

## Find your way around chat

The [Linux v0.1.8 desktop](../../README.md) opens
in **Simple** unless you already chose a view. The gear opens **Settings**.
Change **View** to **Advanced** to see more technical information. Your
preview privacy level stays the same.

| I want to… | Where to go |
| --- | --- |
| Start a chat | Choose **Add contact**, then accept an invite, create one or look up a handle. |
| Return to the chat list on a phone | Use the back arrow beside the conversation name. Your draft stays with the chat. |
| Attach a file, GIF, image, video or voice note | Choose **+** beside the message field. Available actions depend on the conversation and device. |
| Copy, reply, react or edit | Open **•••** on the message. Choose **Copy source** for the original text. |
| Mute a chat or see its security details | Open **•••** beside the conversation name. Choose **Inspector** for details. |
| Manage linked devices, check a passphrase or disconnect a browser | Open **Settings → Account**. Older instructions call this panel **Account and Vault**. |
| Manage routers or review failed sends | Open **Settings → Connections** or **Settings → Advanced → Pending delivery**. |

Use [Voice call](#voice-calls-in-dms) in the DM header or
[Watch Together](../../docs/MEDIA.md#watch-parties) beside a shared YouTube
link in a DM or Space channel. Each viewer chooses a source on the
[development desktop](../../docs/MEDIA.md#hosted-media-provider-adapters).
**Open local copy** plays an MP4 or WebM without contacting YouTube.
On Linux with `yt-dlp`, **Play video** can fetch a temporary copy and
**Download video** saves it. **Load YouTube player** uses the embedded
player without a developer key. The published v0.1.8 still needs a configured desktop.

## Architecture & Files

- [`launch.py`](launch.py) — Pure Python 3.10+ stdlib turnkey launcher and
  capability-injecting loopback HTTP/1.1 gateway:
  - Spawns `wbgd` (`target/release/wbgd` or `target/debug/wbgd`) or attaches to
    an existing `<data-dir>/daemon-ipc.json` (`--attach`).
  - Binds strictly to `127.0.0.1:<ui-port>` (refusing all non-loopback hosts,
    DNS-rebinding `Host` headers, and non-loopback upstream URLs).
  - Serves static UI assets with strict Content-Security-Policy
    (`default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self'; style-src 'self' 'unsafe-inline'`).
  - Protects browser API traffic with an ephemeral `HttpOnly; SameSite=Strict`
    cookie plus `X-Wbg-Ui-Request: 1` CSRF header while injecting
    `X-Wbg-Capability` server-side to `wbgd` (and also accepting direct
    constant-time `X-Wbg-Capability` authentication).
    When a browser sends an `Origin`, it must match the loopback `Host` and
    port used to open the UI. The browser's address can be an SSH forward.
    Headless browser administration stays on the daemon's private owner IPC.
  - Streams `POST /api/v1/events` (`application/x-ndjson`) concurrently over
    HTTP/1.1 chunked transfer encoding.
- [`ui/index.html`](ui/index.html), [`ui/styles.css`](ui/styles.css),
  [`ui/app.js`](ui/app.js) — Zero-CDN, zero-`node_modules` HTML5 / CSS3 /
  vanilla ES2022 client implementing the full
  [`docs/WBG_E2E_SPEC.md`](../../docs/WBG_E2E_SPEC.md) Section 5 surface plus
  encrypted voice and screen-share call rooms:
  - Pseudonymous `WBG0` account creation with a separately opted-in Home Server
    handle claim (`--publish-public-handles`), SQLCipher vault unlock/lock, desktop
    window-close auto-lock in `wobbegong` (`spawn_window_exit_monitor`, disabled
    with `--keep-alive`). **Recover access** on the login screen and in
    **Account and Vault** helps you pair a new browser with the original host
    or reopen its intact vault after reinstalling.
  - Server Manager & blind onion relay mesh modal (`POST /api/v1/servers`,
    `POST /api/v1/servers/select`, `SealedEnvelope` fixed-bucket status bar, and
    automatic 2-hop split-trust routing across discovered mesh relays).
  - **Mesh and routers → Network diagnostics** shows who opened each router
    link, its last forwarding check, pending DMs, receipt waits and retries.
    Open it from **Pending delivery** for guidance on timeouts, approval and
    older routers. A single local connection can reach a second router.
    A successful forwarding check does not confirm storage or delivery.
  - Zero-blob `@ Handle` contact lookup (`POST /api/v1/contacts/resolve`) plus
    1-shot X3DH cryptographic invites, Double Ratchet DMs, 60-digit safety code
    out-of-band comparison & Verified Shield toggle, author-signed inline message
    edits (`(edited)`), ephemeral E2EE typing indicators and DM status badges.
    These distinguish a local queue, a forwarding attempt and a router's
    confirmation that it saved an encrypted copy. Only a verified receipt
    from the recipient advances a DM to delivered or read.
    If the send result is unknown, follow the retry prompt. An unchanged
    draft can reuse its send ID to avoid a duplicate. After a lock or reload,
    check the conversation first. Recipients can reread messages and save
    attachments. [How retries and media copies work](../../docs/MEDIA.md#reusable-encrypted-attachments)
  - Pure-DOM zero-`innerHTML` Markdown & fenced code block renderer (with 1-click
    `Copy`), `Ctrl+K` / `Cmd+K` quick switcher & local message search, unread
    count badges + WebAudio notification chime, and 16-emoji reaction picker.
  - Pairing and the app follow the system appearance by default. Use **Theme**
    to choose Midnight OLED, Bioluminescent Reef, Abyssal Slate or Daylight,
    or switch back to System. The browser remembers the choice for this
    Wobbegong address and port. In development builds, open **Account and
    Vault** to pick a theme directly and choose **Accent color**. Iris,
    Teal and Sky blue have light and dark versions. Choose **Theme default**
    to restore the original colors.
  - [Review Space invitations](../../docs/PRIVACY.md#before-joining-a-space)
    in Chats. In development builds you can dismiss an invitation or
    agree to the rules to open the Space. **Space rules** shows the
    version and any recorded acceptance time.
  - Serverless Spaces, `#text` / `#media` / `voice` channels, encrypted Space
    `#channel` history snapshot sync for newly invited members, member revocation
    with `Epoch #N` SenderKey rotation, replies, side threads, emoji reactions,
    and cryptographic delete tombstones.
  - 64 KiB encrypt-before-transfer media upload, clipboard image paste &
    drag-and-drop, click-to-zoom image/screen lightbox, client-side `Blob`
    decryption (inline images, GIFs, video, and audio). Received previews stay
    in memory until lock. The vault setting can keep newly fetched ciphertext
    for offline use. An attachment already visible in a DM can be reused in
    that DM without a second upload. The original encrypted blocks still need
    to be reachable. Website previews require a click by default. Development
    builds also support [site permissions](#choose-what-loads-in-a-chat).
  - **+ → GIF** beside the compose box searches three bundled Open Doodles
    animations. Select one to stage it as an encrypted attachment. Searching
    and viewing the picker work offline. The source files total about 172 KiB.
    [Open Doodles license](https://www.opendoodles.com/about)
  - **Search → Open Discord export** previews a server channel from an authorized
    channel JSON export or a Discord Data Package ZIP. With that channel open,
    **Add Discrub ZIP or JSON pages** accepts a matching ZIP page group or
    extracted pages. Save with consent and search message text and authors
    locally. The view clears on lock or reload.
    [Import scope](../../docs/IMPORTS.md#current-implementation-boundary)
  - Encrypted voice & screen-share call deck (`/api/v1/calls/*`) with audible
    `WBGPCM1` (16 kHz mono Int16 PCM + jitter-buffered WebAudio playback, mic
    gain / speaker volume sliders, speaking-ring VAD, and 440 Hz headless
    test-tone fallback) plus ~3 FPS encrypted JPEG screen sharing. Stopping
    capture clears both views and the fullscreen preview. Viewers clear the
    last picture after a short idle timeout if the stop notice is lost.
- [`test_client_ui.py`](test_client_ui.py) — Standalone stdlib verification
  suite exercising loopback refusal, `401` query-string rejection, CSRF/cookie &
  `X-Wbg-Capability` auth, CSP & asset invariants, all REST + streaming NDJSON
  endpoints, daemon spawn/attach lifecycle, and headless Node.js runtime
  execution.
- [`test_real_browser_e2e.py`](test_real_browser_e2e.py) — Real headless
  Chromium (`playwright`) E2E verification suite driving two isolated browser
  contexts against a live 3-node `wbgd` cluster (blind onion relay + Alice +
  Bob) across onboarding, 1-shot X3DH invites, 60-digit safety codes, 1:1 Double
  Ratchet DMs, multi-chunk encrypted media decryption, Spaces, threads,
  reactions, tombstones, epoch revocation, and encrypted call frames with zero
  console/CSP/HTTP errors.

## Choose what loads in a chat

1. Open the **Settings** gear, choose **Privacy** and find **Preview privacy**.
2. Leave **High** selected to use local previews and small authorized
   Wobbegong images and GIFs without automatically contacting websites.
   Choose **Paranoid** to reveal each item yourself, even a cached image.
   In a chat, **Show included preview** reveals a card already in the
   message. **Load once from example.org** contacts that website.
3. To automate website previews, open the chat first. Choose **Medium**,
   expand **Allowed and blocked websites**, enter a site such as
   `example.org` and choose **Allow in this chat**. **Low** also offers
   **Allow across accepted chats**. An approved site can see which URL
   the Wobbegong host requests, its IP address and when you viewed a link.
   Use **Block site** to stop contact with that HTTPS site through the
   chat controls. Use **Revoke** to remove a saved approval.
4. Choose **Save and apply**. Check the active level and save status.
   **Cancel** discards edits. A site approval can become active again if
   you return to a less restrictive level.

For finer control, choose **Custom** and select **Start from** before
editing the groups. **Tap** waits for you and **Never** disables that
preview. The stricter rule wins. For example, setting **GIFs on this
device** to **Never** also prevents GIF previews from Wobbegong. Website
permissions never start the YouTube player or a provider search for you.

In **Activity and alerts**, set **Share when I’m typing** or **Share DM
read receipts** to **Never** and save before opening the conversation.
Both start on, even with Paranoid previews. Private reads clear the
unread count and leave delivery confirmation in place. This vault keeps
those reads private if you later turn sharing on. Previously queued read
receipts may still arrive. For enabled message alerts, choose a generic
alert with or without sound, sound alone or **Never**. Quiet hours and
muted chats still apply. Android mailbox alerts are separate. Changing
**Start from** keeps your activity choices. Resetting all Custom choices
restores the defaults, including typing and read sharing.

**What carries over.** Your level and Custom choices stay in the vault
across restarts and port changes. They apply to browsers paired to that
same vault. A linked device with its own vault has separate settings.
Check **Allowed and blocked websites** in each browser. This list stays
with the browser profile, address and port. The portable and
separate-account launchers can change ports on restart. See
[privacy limits and storage](../../docs/PRIVACY.md#preview-privacy).

## Read long messages

DMs, Space messages and thread replies longer than eight lines or 800
characters show up to four lines and 400 characters at first. Use the
line count below the preview to expand it, then **Show less** to fold it
again. **Copy full text** copies the original message, including Markdown
and line breaks, even when the preview is collapsed. A single long
Wobbegong code keeps its compact copy button.

The preview renders emphasis, lists, inline code, fenced code and links
in DMs and Spaces. Raw HTML stays text. Select a link to review its address.
Choose **Copy link** or **Open in browser**. The Linux desktop launcher
asks the system browser to open it. A paired browser opens a separate
tab. The Android preview asks the system to handle the link and can lock
on leaving the app. A blocked launch leaves the address available to copy.

## Update Wobbegong

The Linux v0.1.8 desktop checks for a signed
update once after the first unlock of each launch on recognized packages
and stable portable installations. If a newer version is available,
**Update Wobbegong now?** shows the installed and offered versions.

- **Yes** opens the Wobbegong-only update in a local terminal on supported
  packages. Confirm there. If the terminal action is unavailable, use
  the manual command in Settings.
- **No** skips the prompt for this launch. Scheduled updates stay unchanged.

**Open offline** skips the startup check. Use **Settings → Update** to
see the result or retry. Manually paired
browsers and headless sessions keep their manual update controls.

**Linux v0.1.9 development builds** have three
[update modes](../../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#development-update-modes).
New installations and upgrades switch managed schedules to Automatic.
It runs in the background without opening a terminal or
asking for an administrator password. A successful upgrade restarts the
running app and locks your vault, even during a call. Keep your passphrase.
Unsent text in the window can be lost and transfers may need retrying.
**Settings → Update** shows versions, errors and
withdrawal notices. To change modes on an installed system package,
choose one command below. Each command asks for
confirmation, installs any available Wobbegong update and sets the
policy for everyone on that computer until the next installation or upgrade.

| Mode | Command | Desktop behavior |
| --- | --- | --- |
| Automatic | `wbg updates automatic` | A system timer updates only Wobbegong every 15 minutes, even when the desktop is closed. |
| Ask first | `wbg updates ask` | Checks when due after unlock and every 15 minutes while visible. **No** hides that version in this browser. You can still install it from Settings. |
| Manual | `wbg updates manual` | Waits for you to check for updates. |

Under **Settings → Update**, **Checks in this browser** changes local
prompts when available. It cannot change system scheduling. A recognized
portable desktop can check and offer the manual command. Close the app
before running it. Offline launches and remote browsers skip recurring
desktop checks. The [Android trial](../wobbegong-android/README.md#update-a-signed-trial)
checks every 15 minutes by default while open on an unmetered connection
and needs Android’s confirmation to install.

To check manually outside Automatic mode on a supported system package from v0.1.7 onward, go to
**Settings → Update → Check for updates**. If a newer signed release is
available, choose **Update Wobbegong**. Review the indicated versions and
confirm in the terminal. Reopen the app after it reports success.
When recurring checks are enabled, opening **Update** refreshes an expired
desktop offer. Where the terminal cannot open, **Copy update command** copies `/usr/bin/wbg updates install`
for a recognized system package. Paste it on the host and confirm. This
updates only Wobbegong. The v0.1.9 installer enables Automatic. Portable and
manually selected installations retain the full installer command.
A development checkout uses the
[source update instructions](../../DEVELOPMENT.md#try-the-development-build).

On Linux v0.1.6, unlock the vault and choose **Update** beside the close button in
the upper-right corner of **Account and Vault**. If prompted, select how
Wobbegong was installed on the computer running it. On recognized
installations, **Check for updates** asks that computer to fetch a signed
notice from GitHub. Opening the panel alone makes no update request.

In v0.1.6, when you open a supported Linux system package from the desktop launcher,
**Update Wobbegong only** opens a local terminal. Other packages and your
update schedule stay unchanged. If a system dependency needs an upgrade,
the updater stops and reports the problem. Confirm the Wobbegong update
there and enter your administrator password if prompted. Wait for the
terminal to report success before restarting Wobbegong. Manually paired
browsers and portable installations do not offer this action.

Alternatively, choose **Copy update command** and paste it into a terminal on that computer.
**Show command** lets you inspect it first. For APT or pacman, the command
updates only Wobbegong. After it succeeds, finish calls and transfers, then
reopen the app or restart the service. For the default stable portable
installation, quit the app before running the command. Follow the
[Linux update guide](../../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md)
for custom paths and preview builds.

On the signed Android trial, **Version & updates** opens a confirmation
before leaving your vault. Save drafts and finish calls first.

## Transfer browser settings

1. Unlock Wobbegong and open **Settings → Appearance → Transfer browser settings**.
   Only **Theme** is selected by default. Select **Accent color** to
   copy the accent independently. Select **Browser layout** to
   include **Simple** or **Advanced**. Select **Quiet hours** to include
   that preference. An enabled schedule reveals your usual quiet times.
2. Choose **Copy selected settings**. If clipboard access is unavailable,
   copy the selected text manually. Move the code to your other browser
   through a channel you trust. Anyone with the code can read it.
3. Open the same panel there, paste the code and choose **Preview changes**.
   Uncheck anything you want to leave alone. Choose **Apply selected settings**.
   If a selected setting changed after the preview, the code stays in the
   form. Preview it again to compare the new values before applying.

Older versions reject the entire code if it includes an unfamiliar setting.
When copying to one, leave **Accent color** and **Browser layout** unchecked.

**System** follows the destination display. Quiet hours use local time on
the destination. Turning quiet hours off leaves any previous times there
intact. Closing the panel or locking clears the code in the form. Clear
your clipboard separately, including any synchronized clipboard history.

The selected preferences apply to the receiving browser and site address.
The Android development app [saves these four choices on the phone](../wobbegong-android/README.md#transfer-display-settings).
Accounts, notification permissions, router approvals, privacy controls,
network and media storage settings stay separate. You still need your
normal sign-in and recovery method.

## Voice calls in DMs

Both people need a client with direct calls. On Linux, update both
desktops to v0.1.8 and restart.

1. Open the DM and choose **Voice call**. The other person chooses **Answer**
   or **Decline**. In standard mode, allow microphone access when prompted.
   You can talk without turning on a camera or sharing a screen.
2. Keep chatting while the call bar shows who is connected. Use **Mute**
   or **Unmute** for your microphone. After reconnecting, unmute to speak.
3. Open **More** for devices, optional sharing and other controls. Choose
   **End call** to hang up.

If **Require verified contacts** is on, compare safety codes and verify the
contact before calling. Both people must verify each other for camera sharing.

## Voice channels and gaming shortcuts

Create a **Voice** channel in your Space, select it and choose **Join Call**.
Check **Audio & screen** and the names in the call before sharing.
Updated apps send new audio and screen frames only to the people listed
as joined on the sender’s device. **Any Space member can join without
approval.** For a private group, use a separate Space with only those members.
An unmatched custom room name stays local.

If you see **Last known**, wait for reconnection and choose **Sync**.
A delayed leave can keep someone on the list. Earlier copies cannot be
recalled. Everyone needs an updated app for [Space calls](../../docs/MEDIA.md#space-call-audience).

For a presentation, choose **Format → Owner broadcast** before joining
a channel call. The Space owner chooses **Join as presenter**, then turns
on the microphone, camera or screen as needed. Other members choose
**Join as listener**. Listening needs no capture permissions. Use **Leave**
and choose **Group call** to return to the separate discussion. A broadcast
is private to the Space. All members can see who joins.

Open **Channel controls** to choose how you transmit.

- **Standard** lets you unmute deliberately or hold to talk.
- **Hold to talk only** allows pictures and stops continuous microphone
  and tab audio. Hold the button or focus it and hold Space or Enter.
- **Listen only** stops outgoing audio, camera and screen sharing, including
  a pending permission request. Changing back leaves the microphone off.

Optional single-letter shortcuts start off. Assign separate keys to hold to
talk, mute the microphone or toggle deafen. A duplicate disables both actions.
Shortcuts apply while the call panel is open in the focused window, outside
text fields and dialogs. A game or operating system may intercept keys.
Releasing the talk key, switching away or closing the panel ends held speech.
Use **Mute microphone** for an open microphone.

Selecting another voice channel ends the old call. Join again to transmit.
Rejoining restores the channel's settings until the vault locks. The client
skips screen and camera pictures when two audio sends are waiting. This
prioritizes voice locally. It cannot guarantee an uninterrupted call.

## Non-Negotiable Security Boundaries

- Enforces all boundaries in [`AGENTS.md`](../../AGENTS.md):
  - Numeric IPv4 loopback `127.0.0.1` only.
  - **Zero URL query strings**: every `/api/v1/*` request uses clean path-only
    URLs, `X-Wbg-Capability` headers, and JSON request bodies; any request URL
    containing a query component is rejected with `401 Unauthorized`.
  - [`clients/wobbegong-local`](../wobbegong-local/) remains a completely
    separate local plaintext prototype and is never relabeled as encrypted.

## Usage & Verification

The desktop and headless binaries check the current and previous vault
directories before creating a new account. The Linux desktop pairs its browser
automatically when supported. [Find your vault after reinstall](../../README.md#find-your-vault-after-reinstall).

**Keep the original vault and its passphrase.** Pairing gives a new browser
access to the same host. It does not transfer the account to another device.
Do not run duplicate vaults or roll back a stale copy. That can reuse message
keys or undo deletions. A router cannot reset a passphrase or supply the vault.
The separate native recovery tools use a different account format.

<a id="local-device-id-in-development-builds"></a>

<a id="local-device-id-in-linux-v015"></a>

### Local device ID in Linux v0.1.6

Open **Inspector → Security → Account identity and public key** to see
the local device ID. Select it to copy the full ID. The client creates a
separate signing key when you create a vault or first unlock an older one.
Your account ID, contact safety codes and existing conversations stay the same.
All browsers paired to this vault show the same device ID.

Copying an upgraded vault also copies the device key. Two copies made
before the upgrade can each generate a different key. Neither result
proves that a second installation is authorized. Keep only one copy live.
Use a separate device request to try the link preview.

### Link a second device in the app preview

Use Linux v0.1.8 or the private Android build with a disposable account.
An approval records a
device key. The linked app still needs the original device for account
recovery and regular chat. The [Linux inbox preview](#receive-ordinary-texts-while-the-desktop-is-off)
can receive new texts and reply from the desktop app or a terminal after
separate approval.
A second browser paired to the same running host shares that host's vault
and device ID.

1. On a **fresh installation** with no vault, open **Link device**.
   Earlier builds call this **Use an existing account on this device**.
   Set a separate
   device passphrase, repeat it in the first-time setup field and
   select **Create device request**. In newer private Linux and Android
   builds, Enter moves from the first field to confirmation. Press Enter
   there to create the request. Keep this screen open. If you
   close it, the private app keeps the pending request. Enter the
   same device passphrase and choose **Reopen saved link**. Earlier
   builds call this **Reopen saved link or renew expired request**.
   **Finish before** shows the original deadline.
   At expiry, the request code disappears. Choose **Return to device
   sign-in** and reopen with the device passphrase. This creates a new
   request and device ID. Compare the new ID and use a new approval.
   If a linked device shows first-time setup, choose **Already linked?
   Reopen saved link**. **Set up a new link** returns to enrollment.
   Switching clears both fields without submitting either passphrase.
   On a device already linked, enter its passphrase once and press
   Enter in the first field to reopen the directory. This leaves
   saved messages hidden. Opening the panel hides the account forms,
   clears the new-account passphrase and cancels any pending router
   preview. In newer private Linux and Android builds, **Link device**
   opens this panel when the original vault is absent. After creating
   a request, choose **Saved link** to return to it. Closing a saved
   link leaves both account forms closed until you choose what to do.
   In source builds after `1ad38e869a41`, **New account** asks you to
   confirm that you want a separate account when a saved link is present.
   Creating one hides the link and its chats on this device. Choosing
   **Saved link** clears the confirmation and the new vault passphrase.
2. On the **original device**, unlock your test vault. An [original Android
   phone](../wobbegong-android/README.md#approve-a-new-device-from-an-android-phone)
   can scan the request and the device ID in two steps. In **Account and
   Vault → Approve a device or revoke a link**, paste the request or
   scan it into the request field with a trusted offline QR reader.
   On the new device, open **Show device ID separately**. Enter all
   eight groups in the original device’s ID field, with or without
   spaces or hyphens. Alternatively, scan the separate ID code into
   that field and tick the comparison box after checking all eight
   groups against the new screen. Use the live screen for this check,
   even if someone sent you a request and an ID together.
   Optionally enter a **Private device name** such as “Travel phone”
   so you can recognize this device in the list. Enter your original
   vault passphrase.
   Choose **Approve my device** only for a device you control.
   If the original vault locks or you lose the QR code, unlock it, reopen
   the device list, select the device and choose **Show approval again**.
   Compare all eight groups with **Show device ID separately** on the new
   device. Confirm the match, enter the original vault passphrase and
   choose **Show approval QR code**. This keeps the original 15-minute
   deadline and requires an active local approval. Only the new device
   can tell you whether linking finished.
3. On the **new device**, paste the approval and independently enter
   the full account ID from the original screen. On Android, you can
   [scan the approval and account ID separately](../wobbegong-android/README.md#scan-a-desktop-approval-or-revocation).
   Open **Show account ID** on the original device you unlocked for
   the second scan. Compare the entire ID on both screens before
   confirming the match. Enter the new device's passphrase and select
   **Confirm account link**. To get contacts or recent texts now,
   use **Confirm and request a one-time copy** instead. It prepares
   a signed request on this device after the account check succeeds.
   Nothing is sent automatically. If the request fails, the confirmed
   link stays in place. Use **Request an update** to try again.
   For [ongoing history sync](#set-up-shared-history-in-the-app), open
   **Request ongoing history sync** before confirming and pick one chat
   or two to four chats. The original desktop still chooses the contacts.
4. When the private Linux or Android inbox app finds a saved link on
   startup, it opens the blank device passphrase form. Closing it keeps
   it closed until you choose **Saved link**, open **Use an existing
   account on this device** or restart the app. In a regular paired
   browser, open the panel manually. Enter the separate device passphrase
   and use **Reopen saved link** to check the current status. If you
   mistype the passphrase, select any reading shortcut again after
   retyping it. Enter opens only the directory on a confirmed link.
   Unfinished requests expire after 15 minutes. Renewal assigns a fresh device ID,
   so check it again. A confirmed link keeps its ID. Reopening it lists
   local contacts without fetching or displaying texts. Use
   [Find a saved conversation](#find-a-saved-conversation) to pick a
   chat by name or account ID. Creating a separate chat account in this
   profile hides the preview.

The request and approval QR codes contain the text in the boxes below them.
The device ID code comes from the pending link on the new device.
The account ID code comes from the unlocked vault. The desktop accepts
output from a QR reader that types or pastes text into the selected field.
On Android,
[scan a desktop approval or revocation](../wobbegong-android/README.md#scan-a-desktop-approval-or-revocation)
with the rear camera. Use the live account screen for the ID check.
For other codes, use a trusted offline reader or
transfer the text privately. Hiding the app clears the form. Reopen the saved link
or approve the same unexpired request again to redisplay the codes.
The original device lists up to 16 approvals, including unfinished ones.
On renewal, **Check the expired device ID** lets you compare the old ID
with this list. It hides the current QR codes while open. Review it before
leaving the renewal screen. The old ID will be gone on the next unlock.
Only revoke a matching entry if you know it is unused. Close the review
and compare the **new** device ID before approving the new request.
Keep passphrases on their own devices and keep the original vault.

For one account on a desktop, phone and tablet, repeat the linking
steps on each fresh installation. Give each device its own name and
check that the device IDs differ. Keep the original vault on the desktop.
[Share selected chats](#set-up-shared-history-in-the-app) with each
device to catch up when the desktop is online. To receive new texts
and reply with the desktop off, [set up an inbox](#set-up-the-linked-inbox-in-the-linux-app)
for each contact on each device. A contact can approve the phone and
leave the tablet without inbox access.

When you come back, enter that device’s passphrase and choose
[**Reopen last chat**](#find-a-saved-conversation) to keep reading offline.
The phone and tablet each remember their own last chat. To collect new
messages, check the inbox separately. Use **Receive only** if you want
queued replies to stay on that device.

Once the new device shows **Account link confirmed**, you can make a
first copy of contacts or recent texts. On the original desktop, close
**Show account ID**, compare the device ID under the approval with the
linked screen and choose **Choose what to copy to this device**.
For names and IDs alone, use **Choose contacts without texts**.
Both open the transfer form with only that device selected. Give the
desktop the update request from confirmation within 15 minutes. If
you confirmed without a copy, choose **Request an update** on the
linked device first. A new request replaces the previous one. Then
[copy contacts](#copy-contacts-without-texts) or
[copy selected conversations](#copy-selected-text-history), starting
with the original device’s selection. Sharing
ongoing updates requires [separate permission](#set-up-shared-history-in-the-app).

If the app closes during a transfer, use the same linked device. On
newer private Linux and Android builds, enter the device passphrase and
choose **Reopen update QR** at sign-in. This displays the original request
and its expiry without opening messages or replacing the request.

Ordinary sign-in keeps the code hidden. Choose **Continue pending update**
to see the deadline and open the transfer form. Under **Update devices or
read a conversation**, enter the device passphrase and choose **Reopen
pending request**. For **Continue catch-up**, check that the selected
conversation matches the full contact ID. Reopening keeps the original
15-minute deadline. If the desktop already prepared an encrypted copy,
you can go straight to **Import update**. Creating a new request
invalidates that copy.

Only the most recent unused request made on a supporting build can be
reopened. Importing an update, removing a saved conversation, recording
a revocation or changing the device list checkpoint ends recovery.
If shared history advances the same chat while a **Continue catch-up**
request is pending, the linked device retires that request. A copy
prepared for the old position can no longer be imported. If you still
need a private transfer, select the chat and choose **Continue catch-up**
again. An unchanged sync or a sync of another chat keeps the request
usable as long as the device list and deadline still allow it.
Requests from earlier builds can still be imported if valid.

For subsequent manual updates, open **Send a device list or conversation**
and expand **Choose an approved device** before choosing what to send.
Compare the full ID with the linked screen, then choose **Use this device**.
The picker omits paused and revoked approvals. Selecting a device clears
the previous contact selection, request, passphrase and encrypted output.
You can also enter the ID manually. Only the linked device can tell you
whether it finished linking.

### Find a device

In the original vault, open **Account and Vault → Approve a device or
revoke a link → Find a device**. Search by private name or by one or more
consecutive eight-digit groups of the device ID. Paste the full ID for
an exact match. A complete group of hexadecimal digits searches IDs
only, even if a device has the same name. Recently revoked devices
appear by ID only.

On the original Android phone, you can also [scan the separate device
ID](../wobbegong-android/README.md#find-a-device-on-the-original-phone).
If a request expired, use a group from **Check the expired device ID**
to look for the old approval. The new request has a different ID.

Search runs locally and leaves the choice to you. Compare all eight
groups before selecting a result. Changing the search clears the current
selection and its passphrase. Choose **Show all devices** to start over,
or close the search to approve a new request.

### Name an approved device

On the original desktop, open **Account and Vault → Approve a device
or revoke a link** near the top of the panel. You can name a device
when you approve it. Changing the request or device ID clears the
name field. To redisplay an unexpired approval, [find the device](#find-a-device),
select it and choose **Show approval again**. This keeps any name you
have already saved.

To change a name, choose **Manage device…** beside an active device
(**Name or revoke…** on clients without the history review shortcut).
Compare its full ID with the linked screen, enter a name such as
“Travel phone” and use the original vault passphrase under **Private
device name**. Choose **Save device name**. To clear the name, save
an empty field.

The original vault shows this name beside the ID in the device list,
transfer and inbox pickers, history access review and requests from
your own devices. It stays out of the signed device
list sent to other devices. Names can repeat, so always compare the
full ID. Renaming leaves existing permissions unchanged. Paused
devices keep their names until revocation but cannot be renamed.

### Rename a contact on your devices

On the original desktop, open the DM and choose **Security → Contact
display name** in the inspector. Compare the full contact ID and
original name, enter up to 64 characters and choose **Save name**.
Choose **Use original** to remove your custom name.

The encrypted vault keeps your name separate from the contact’s
identity, safety code and verification status. The other person does
not receive your edit. To update a linked device, sync the shared
conversation while the original is unlocked or send a new contacts-only
copy. No new message is needed. Renaming grants no access to a chat.

On a linked Linux desktop or [Android phone](../wobbegong-android/README.md#name-a-chat-on-the-linked-phone),
open **Find a saved conversation → Select saved copy**. Check the full
contact ID, then choose **Name this chat on this device**. Save a private
name using this device’s passphrase. It works offline and stays on this
device across updates. **Use original name or ID** restores the latest
received name, or the ID for a chat without a copied name. Removing the
saved copy deletes the private name.

In Android Test `12e311486bd3` and the next Linux build, if you linked
an inbox without copying the contact,
you can save a private name before either person sends a text. Finish
inbox setup, then open **Find a saved conversation → Name this inbox**.
Check the full ID, enter a name and this device’s passphrase, then
choose **Save private name**. This saves an empty chat locally. It
doesn’t request history, send a message or mark anything read.

### Copy contacts without texts

Use this to populate the linked device’s contact picker or refresh a
name while keeping its saved messages. The original device decides what
to include. Use matching development builds and finish within 15 minutes.

1. On the linked device, open **Update devices or read a conversation**.
   **Prepare a one-time copy** opens the same form on a newly confirmed
   link with no contacts or inboxes. If you have a pending request,
   **Continue pending update** lets you reuse it.
   Enter its passphrase and choose **Request an update**. Send the request
   privately to the original device.
2. On the original, open **Account and Vault → Approve a device or revoke
   a link → Manage device…**. Compare the full device ID with the linked
   screen and choose **Choose contacts without texts**. This also works
   after a restart. In earlier builds, open **Send a device list or
   conversation**, choose the device and select **Contact names and IDs
   only**. Select up to 16
   verified contacts and check each ID. Use **Find by name or account
   ID** to narrow the list. Checked contacts stay visible even when
   they no longer match. **Review selected contacts** shows everyone
   included in the copy. Uncheck anyone you want to leave out.
   For one contact without shared history or an active inbox approval,
   you can also open the verified chat, choose **My devices**, review
   the matching device and tap **Copy contact without texts**.
3. Paste the request, enter the original passphrase and choose
   **Create encrypted copy**. Transfer the entire code privately.
4. On the linked device, paste the code under **Encrypted copy from the
   original device** or [scan the encrypted update on Android](../wobbegong-android/README.md#scan-an-encrypted-update).
   Enter its passphrase and choose **Import update**.
   The names appear under **Saved conversations** and **Saved contact**.

This one-time copy includes the signed device list. It leaves existing
texts in place and grants no new inbox or history access. A new contact
starts with an empty conversation. To request new texts, compare the
full ID and choose **Set up this inbox** when shown. The linked app
offers only eligible IDs from this transfer. A chat with
shared history or a pending or active inbox uses its existing controls.
If the app kept conflicting names, use **Saved contact** instead.
With three or more eligible contacts, check up to four who use the
same router and choose **Review**. When there are more than four,
search by name or ID. Checked contacts stay visible as you search.
With two to four eligible contacts, **Review all** selects the full
group. Review opens a local form with earlier contacts left unchecked.
No request is created until you confirm.
If you close the app before confirming, reopen the link and choose
**Set up new inboxes**. Select the contacts again. You can use the
saved names and IDs without requesting another copy.
Under **Request other inboxes too**, you can add up to three saved
contacts without shared history or an existing inbox, including contacts
from earlier copies. Compare each full ID. Choose one router and duration
for the group. If any selection is no longer eligible, the app creates
none of the requests. Otherwise, choose **Show private request** and
transfer its encrypted code privately to the original device. Use
**Next contact** or **Previous contact** to switch requests. The old
QR code closes. Check the request number and full contact ID before
opening the next code. Switching requests leaves the deadline unchanged.
Each inbox needs separate approval and acceptance. Unselected contacts
stay on the device. **Review inboxes after approval** opens a new review
and clears the displayed codes.

To start a new inbox without a copy, first confirm the account link
on the new device. On the original, choose **Set up new messages only**
below the approval or under **Manage device…**. Select a verified chat
and compare the full device ID. Enter the vault passphrase and confirm
the local review. If this device needs an inbox, you can
[show the public contact ID to the phone](../wobbegong-android/README.md#scan-a-contact-id-for-new-messages)
and then show a separate QR code for a saved, connected test router.
Compare the address and public key on both screens. Select **Use this
router for approval** to fill in the router and both IDs, or **Use private
inbox request** to fill in only the IDs. The request, passphrase and
consent start blank. Check the duration and both IDs before approving.
Share the approval privately with the contact for acceptance.

To prepare one code for several chats in the next build, select **Choose
chats together** before choosing a single conversation. This option appears
with two or more verified contacts. With more than four, search by name
or ID. Select up to four and choose **Review**. Check the full IDs before
entering the vault passphrase. Anyone who sees the QR can associate those
IDs. Each inbox still needs separate approval.

**Without a camera**, open the contact QR on the original device to
see the full list of IDs. Keep it private. In the development client,
choose **Set up new messages only → Enter several contact IDs** on the
linked desktop. Paste two to four IDs separated by commas or line
breaks. **Review contact IDs** checks the list locally, even on a new
link without saved contacts. Compare each ID before choosing chats on
one router. [Review any remaining IDs separately](../wobbegong-android/README.md#enter-several-contact-ids-without-a-camera).

If the device already has an approval for any selected chat, the review
shows which ones and creates no QR. Choose the button to review the
remaining chats. Check the shorter list and confirm again. If all the
chats are approved, check acceptance with your contacts. This review
does not renew or change existing permissions.

If you discarded the setup QR, open **Review inbox approvals** on the
original device. Choose the linked phone and [make a fresh search QR](../wobbegong-android/README.md#find-approved-chats-again)
for the approved chats. The linked phone checks that every ID is already
present before showing matches. This works with Android Test `12e311486bd3`
and the next Linux build.

If the linked Android phone already has some of the contact names,
you can still [show several IDs in one QR](../wobbegong-android/README.md#set-up-several-new-contact-ids-together).
The latest Android source lets the phone review saved contacts and new
IDs together for one router. Android Test `289913bb4d05` still requires
separate setup. Match each request to its full ID before approving it.
A scan alone grants no inbox or history access.

When the QR includes chats already sharing history, the linked Android
phone can offer **Set up inboxes for shared chats**. It groups eligible
chats by their history router. Review one group at a time and keep the
original device unlocked to receive the requests. The private request
list stays separate. **Change contacts** returns to the scanned list
before sending and clears the previous confirmation.

In Android source after `464285be7c71`, **More from this scan** lets
you review unused IDs after requesting a group. Show any private codes
to the original device before tapping **Review remaining IDs**. This
closes the codes and clears your selections, router, passphrase and
consent. Each group needs a new confirmation. Closing the form clears
the list.

After both groups have been requested on the same router, you can
choose **Wait for setup** with the total count **from this scan**.
Share all private codes first. Check each ID and confirm **Receive
only** once. Each contact still has to accept separately. If the
addresses or keys differ, check the groups separately.

On a linked Linux desktop or Android phone running the latest source,
you can also start with a new ID under **Set up new messages only**.
Before choosing a router, select **Include saved contacts**. Your entered
IDs start selected. Choose saved contacts on the same router for up to
four IDs in total. Compare the full IDs, choose **Review** and confirm
the router and duration. **Change contacts** keeps the entered IDs and
clears the saved selections, router and consent.

To add a different chat on an already linked Linux desktop or
[Android phone](../wobbegong-android/README.md#add-another-chat-to-a-linked-phone),
open **Find a saved conversation**. Clear the search and choose
**Add another chat**, or paste the full new account ID and choose
**Set up this ID for new messages**. Check the ID, select the router
and confirm the duration. Each chat needs its own approval and acceptance.
This keeps the existing device link and requests no earlier messages.

If you closed the copy on the original device, open **Manage device…**
beside the matching device and expand **Use a private inbox code**.
Choose the contact shown with the code. With more than four contacts,
search by name or ID. Changing the search clears your selection.
Check the full contact ID and choose **Review private request**. This
fills in the two IDs. Compare the router key, match the duration and
enter the request before confirming. Repeat for each requested chat.

The linked app clears an open request code and its QR parts at the
earlier of the saved approval and inbox deadlines. If only the inbox
deadline is available, that is when the code clears. This cannot erase
a code you already copied to the clipboard. If both devices approved
in time, you can still check for setup until the inbox expires.

If the app locks before you request inboxes, reopen the saved link and
expand **Set up new inboxes**. This list includes eligible saved contacts
from earlier transfers. Select up to four contacts who use the same
router. When there are more than four, search by name or ID. Selected
contacts stay visible when you change the search. Compare each full ID
and choose **Review**. Enter the router, duration and passphrase in the
request form. Locking the app clears the selection. Pending requests
remain under **Finish inbox setup**.

On an original Android phone in **Router only** mode, leave the
contacts-only copy open. Choose **Show router QR code** for a saved, connected
router. This separate code contains the router address and public key.
Share it privately. On the linked phone, choose **Scan router QR code**
and compare the full invitation before confirming. Opening the router
code closes the encrypted copy QR. Each code can be reopened separately.
After the linked device imports the copy, select the requested contact
under the router QR if prompted. Check the full ID and choose **Use
private inbox request** to open a fresh approval form.

Check the linked phone’s build before sharing a private Wi-Fi router
code. Android Lab accepts only its built-in private address, port and
key over Wi-Fi. Android Test needs a loopback invitation and a local
router or test tunnel. Android Test `7038ead7b4ae` warns about an
unsupported private address and keeps the draft open for correction.

In Android Test `f9fb7de064ba`, you can recover the same router
code after closing the copy or approval. On the original phone, open
**NET → Relay and peer connections**. Choose **Show router QR code**
for the saved, connected test router. Compare the address and full key
on both devices. This code contains no device approval or message history.

After sharing an approval, the original Android phone can prepare the
next one on the same connected router. Below the approval, choose a
verified contact, compare the full ID and tap **Review another request**.
This clears the previous code. Check the device and router again, match
the duration and reply sharing, then scan or paste the next request.
Each approval needs its own confirmation and vault passphrase.

If shared history syncs a chat after you request a copy, the linked
device keeps that synced name when the copy disagrees. The transfer
doesn’t say which name the owner chose last. **Kept names from shared
history** shows how many differed. Other contacts in the same copy
still update. Sync the chat again or request a fresh copy to get the
current name. This also applies to names included alongside recent chats.

### Copy selected text history

After confirming the link, request a signed list of the original and
approved device IDs. You can include up to 16 read-only conversations. Use the
same development build on both devices, keep both clocks accurate and
finish within 15 minutes.

1. On the **linked device**, reopen the link if needed. Open **Update
   devices or read a conversation**, enter the device passphrase and choose
   **Request an update**. Send the request privately to the original
   device. A new request cancels the previous request.
2. On the **original device**, open **Account and Vault → Approve a device
   or revoke a link → Send a device list or conversation**. Choose an
   approved device or enter its full ID. Compare the ID with the linked
   screen. Choose **Device list only** to leave all saved chats unchanged,
   or select a verified conversation to include its recent texts.
   Under **Other contacts in this recent copy**, each contact starts at
   **Leave out**. Choose **Name and ID only** or **Include recent texts**
   individually. The 16-contact limit includes the first conversation
   and both types of additional contact. Use **Name and ID only** or
   **Leave out** for chats that already use [full history](#catch-up-on-a-full-conversation)
   or shared history. Including recent texts for one of those chats
   prevents the whole import.
   Check each contact ID, paste the request
   and enter the original passphrase. Choose **Create encrypted copy**.
3. If the desktop offers one, four or sixteen QR codes, you can
   [scan the copy from Android](../wobbegong-android/README.md#scan-an-encrypted-update).
   Choose **Play parts automatically** to cycle through a set hands-free.
   Otherwise choose **Select entire code**, transfer it privately and
   paste it into **Encrypted copy from the original device**. After
   either method, enter the linked device’s passphrase and choose
   **Import update**. A successful import consumes the request. It
   refreshes only the selected contacts. Names-only entries keep any
   saved texts and permissions. This transfer grants no ongoing access.
   For chats selected with texts, the desktop’s recent texts
   replace the previous snapshot, including when no eligible texts
   remain. The app shows the first selected chat together with texts
   already delivered to this device. Only the displayed page is marked
   read. The other imported chats show their updated unread counts
   in the directory. If a newer text arrived while
   the copy was in transit, you can see it immediately. Use **Older
   saved texts** for messages beyond the newest 50.
4. Under **Saved conversations**, select a chat, check its ID, re-enter
   the device passphrase and choose **Read saved copy**. After reopening
   the link you can choose a conversation before reading any messages.
   **View saved device list** reopens the last signed device list offline.
5. To forget a local copy, select it, expand **Remove a saved copy**,
   check the confirmation box, enter the device passphrase and choose
   **Confirm removal**. This also cancels a pending update. The original
   conversation and the other saved chats stay intact.

Each copy includes the contact ID and label, timestamps, direction and up
to 50 recent texts. Size limits can reduce that count. A linked device can
save up to 128 contacts. If the combined update exceeds 60 KiB, choose
fewer chats and send separate updates. An ineligible contact stops the
whole export. Chats with a deletion timer, expiring or deleted messages,
files and embeds are excluded.

New texts, edits and deletions appear on the next manual refresh for
that contact. Copies on another device can remain out of date, including
after a block or timer change. These copies grant no ability to send,
recover the account or approve another device.

#### Catch up on a full conversation

For a longer gap, use this separate manual transfer for one verified
conversation. Both devices need the same development build. It includes
eligible texts in the original vault, including older history. Files,
embeds, expiring texts, messages over 8,192 UTF-8 bytes and conversations
with a deletion timer stay excluded. It does not merge the separate
15-minute offline text sessions into the original conversation.

1. On the linked device, open **Update devices or read a conversation**.
   Enter the device passphrase. Expand **Catch up on a full conversation**
   and choose **Request full text history** for the first transfer.
2. On the original device, open **Send a device list or conversation**.
   Choose one verified contact, check the device ID and paste the request.
   Confirm that you want to share older history with this device. Enter
   the original passphrase and choose **Create encrypted copy**.
3. Transfer the code privately and choose **Import update** on the linked
   device. Each request expires in 15 minutes. A transfer can contain up
   to 256 changes within the 60 KiB limit. During the initial transfer,
   recent texts with stable message IDs stay available offline until
   their updates arrive. Older copies without IDs are replaced from the
   first page. Other saved contacts stay intact.
4. If more changes are available, enter the device passphrase and choose
   **Continue catch-up**. Repeat steps 2 and 3 for the same contact.
   Use **Continue catch-up** again for later texts, edits and deletions.
   A lost reply can be replaced by requesting again from the last
   successful import. Use the initial request again only if no page
   has arrived yet. While history is incomplete, a saved text may still
   show an earlier version or a deletion may be pending. The final page
   clears any remaining recent texts missing from the full transfer.
5. After reopening, use **Read saved copy**, select the contact and read
   it again. **Older saved texts** and **Newer saved texts** browse
   50 saved texts at a time without requesting another transfer.

When the last verified page said more changes were available, reopening
the link lists that chat under **Unfinished history transfers**. Choose
**Read or continue**, compare the full contact ID, enter the linked
device passphrase and choose **Continue catch-up**. You can request the
next page without opening the saved messages. The contact ID appears
beside the request. Switching chats clears the passphrase and hides the
previous chat’s request code and QR image. To read the messages instead,
choose **Read saved copy**. If the original desktop already shares the
chat, **Review sync** selects just that chat
and fills in its saved history router when available. Review the ID and
router before confirming. A failed check leaves the reminder in place.
The list only reflects the last transfer. Reopening does not check for
new messages or retry replies.

Once catch-up has started, the app rejects recent-copy updates for this
contact to preserve the longer history. Use **Continue catch-up** for
that chat and omit it from recent updates. Removing the local copy also
removes its saved position. A restored original vault may lack that
position. Keep the linked copy and locate the latest original vault.
The first export and exports after changes scan the selected chat, so
large chats can take longer.
The original encrypted vault keeps a per-device index of message IDs,
fingerprints and transfer positions. Revoking the device removes that
index. Removing a local copy on the linked device does not notify the
original vault.

#### Check a device list after restoring a backup

On the original desktop, open **Account and Vault → Approve a device or
revoke a link**. With the app stopped, run
`wbg device list /path/to/original-vault` on Linux to see the same status.

**Paused** means this installation cannot confirm the saved approval.
This can happen after copying or replacing a vault, losing its local
permission file or upgrading an older preview. The desktop still opens
your account. It withholds history, new inbox approvals and inbox replies
from that device. Paused entries still count toward the 16-device limit.
An existing inbox at a contact can keep working until the contact receives
a signed revocation or the inbox expires.

For a lost device, [revoke the link](#revoke-a-device-link) immediately.
For an uncertain entry, [check for a missed revocation](#check-for-a-missed-revocation).
If you still control the device, keep any saved history you need, revoke
the paused entry and [link a fresh profile](#link-a-second-device-in-the-app-preview).
Check the new device ID directly. Adding a new device leaves other paused
entries paused. Keep the original vault intact and leave `device-links.local`
on its original installation.

Use **Device list only** and compare the IDs with the original device.
The saved list shows the last signed update, including approvals that
may still be waiting for confirmation. Manual transfers refresh it once.
The [Linux sync command](#sync-desktop-texts-to-linked-devices) also
refreshes the list with every authenticated page.
If an older vault lacks a change the linked device already saw, it cannot
answer that device's new request. Keep the linked device intact and use
the latest original vault. A higher revision number alone is insufficient.

The check cannot detect an unseen change, a rollback of both stores or
misuse of the original signing key. It cannot withdraw a reply already
issued. New links remember a checkpoint at approval. Links confirmed by
an older preview start at the first successful update. Reissue unfinished
approvals and update requests on the current build.

#### Keep permissions on a separate Linux filesystem

This development option protects a linked device grant when a snapshot
restores both the vault and its matching local permission file. Use a
disposable account for this preview. Losing the separate files requires
[retiring the affected permissions](#retire-lost-permission-storage)
before you can grant access again.

1. Stop the desktop app and its daemon. Use a persistent filesystem that
   stays current when the vault disk is restored. Keep it mounted whenever
   you use the account. A temporary directory, a second folder on the
   vault disk or a volume restored with the same snapshot is unsuitable.
2. Create a private directory on that filesystem as the vault owner.
   Replace the example mount point with your own. Use an absolute path
   without symlinks.

   ```sh
   unset WBG_DEVICE_PERMISSION_BOOT_DIR WBG_DEVICE_PERMISSION_TPM
   mkdir -m 700 /mnt/independent/wbg-permissions
   export WBG_DEVICE_PERMISSION_DIR=/mnt/independent/wbg-permissions
   ```

3. Start the development client or CLI from that shell. Provide the same
   setting to every future process opening the vault, including `wbgd`.
   The setting applies to all vaults opened by that process. Set it up
   independently on the original and each participating contact’s desktop.
   Each desktop keeps its own private files.
4. Link a fresh device and approve its inbox. Enabling the setting pauses
   earlier local approvals and can discard existing contact sessions and
   queued inbox copies. Verify the new link after restarting the app.

If the storage is unavailable, check the mount, permissions and setting
before retrying. Your regular account still opens. A protected link cannot
silently fall back to local permissions. **A failed revocation is still
pending your action.** Reconnect the original storage, revoke again and
deliver the signed notice to contacts. Existing inboxes elsewhere can
continue until they receive the notice or expire.

This covers grants made with this option enabled. Restoring both disks
together, reverting to a backup from before enrollment or using an older
build can defeat the protection. Keep each backup separate from the
permission storage.

#### Protect linked permissions on a single Linux disk

The Linux preview can keep the current permission record in a TPM 2.0
chip outside the vault disk. This requires two dedicated, persistent
allocations per vault. The [disposable TPM test](../../crates/wbg-vault/README.md#verify-single-disk-protection-with-a-software-tpm)
describes the exact layout. Physical hardware is still unverified.
Use a disposable account. Local permission files remain the default.

1. Stop the app and daemon. Use a test host with the two fresh
   allocations provisioned and access to `/dev/tpmrm0` as the vault
   owner. Never run the client as root.
2. Leave `WBG_DEVICE_PERMISSION_DIR` and `WBG_DEVICE_PERMISSION_BOOT_DIR` unset. Set
   `WBG_DEVICE_PERMISSION_TPM=0x01810001,0x01810002` in the environment
   of **every** client, daemon and CLI opening that vault. Substitute
   the assigned indices, first for your linked devices and then for
   inboxes you host for contacts. Keep each pair exclusive to one vault.
3. Approve a fresh link and a fresh inbox. Check both after restarting.
   Enabling this option pauses existing local approvals and can discard
   prior hosted sessions and queued copies. Protect the original and
   each contact's computer independently.

If an old disk image returns, the current TPM record prevents the old
permissions from matching. If the TPM is unavailable, the account can
still open. Previously approved devices pause and hosted inboxes can
lose queued copies. **Retry any failed revocation** after restoring
TPM access. A contact can keep delivering until notified or until expiry.

This protects grants made after enrollment. It cannot protect a machine
whose TPM state is also rolled back, an earlier unprotected backup or a
compromised operating system. A process with TPM access can advance a
record and interrupt service. Keep access restricted. Neither this mode
nor a separate filesystem detects every clone.

#### Limit linked permissions to one Linux boot

If you have one disk and no TPM, you can try this option with a fresh
disposable account. **After a reboot you must approve fresh links or
inboxes.** Your regular account and history stay available. The default
storage setting is unchanged.

1. Stop the app and daemon. As the vault owner, choose a private directory
   on a Linux `tmpfs` separate from the vault filesystem. Use an absolute
   path without symlinks. For a typical Linux desktop, run

   ```sh
   unset WBG_DEVICE_PERMISSION_DIR WBG_DEVICE_PERMISSION_TPM
   export WBG_DEVICE_PERMISSION_BOOT_DIR="${XDG_RUNTIME_DIR:?}/wbg-permissions"
   mkdir -p -m 700 "$WBG_DEVICE_PERMISSION_BOOT_DIR"
   ```

2. Start every client, CLI and daemon opening this account with that
   setting. Each participating desktop needs its own directory, owned by
   the vault owner with mode 0700. Keep it intact across app restarts.
   Logging out can remove the directory. If it disappears during the same
   boot, restart Linux before granting access again.
3. After reboot, repeat setup. On the original desktop, revoke paused
   keys, deliver the signed withdrawals to contacts and link fresh device
   profiles. Contacts can still deliver to old devices until notified or
   until access expires. On a contact's desktop, approve fresh inboxes.
   Old hosted sessions and their queued copies can be lost.

This mode checks the Linux boot ID even if old permission files return.
It cannot protect against restoring a running machine together with its
memory, restoring a backup from before enrollment or a compromised host.
Never back up or share the runtime directory.

#### Retire lost permission storage

For [boot-scoped permissions](#limit-linked-permissions-to-one-linux-boot),
follow the reboot steps above. A normal reboot does not require retirement.

If the disk or TPM is temporarily unavailable, reconnect it and retry.
Check the mount or TPM access and the original environment setting first.
A missing setting can look like lost storage. For a single lost phone
with the storage intact,
[revoke just that link](#revoke-a-device-link).

If the permission files or TPM allocations are permanently lost, use
the **latest original vault**. Stop the Linux client and daemon. In a private terminal, choose
the affected role. Each command asks for explicit confirmation and the
vault passphrase. You can complete this step without a replacement disk.

| What was lost | Command | Effect on this desktop |
| --- | --- | --- |
| Your device approvals | `wbg device retire-storage /path/to/vault links` | Permanently revokes **all** your linked device keys, including paused entries. |
| Permission to deliver to contacts’ devices | `wbg device retire-storage /path/to/vault inboxes` | Ends all hosted device sessions and drops their queued copies. Regular messages remain. |

Run both commands only if both roles were enrolled and lost. After
retiring links, reopen and unlock the desktop on the approved network
to send the signed withdrawals. Contacts can continue delivering until
they receive a notice or their grant expires. Previously delivered
copies can still exist on a lost device.

Replace the [separate filesystem](#keep-permissions-on-a-separate-linux-filesystem)
or provision a fresh [TPM allocation](#protect-linked-permissions-on-a-single-linux-disk)
for each retired role. Keep the same storage type. Reconnecting lost
storage cannot restart retired sessions on the current vault. **Never
combine the lost storage with an older snapshot.** Retirement cannot
change either missing copy. Restoring them together can bring back old access.

#### Check for a missed revocation

If you know a device was lost or revoked, [revoke it again](#revoke-a-device-link)
immediately on the restored original. If you are unsure about an approval,
the Linux preview can ask a verified contact for a copy of your earlier
signed revocation. Check before sharing history or approving new inboxes.

1. On the restored original, open **Account and Vault → Approve a device
   or revoke a link**. Find the full ID of the device still listed as approved.
2. Ask a verified contact who accepted that device’s inbox to leave their
   updated Linux app unlocked. Connect both desktops to the same pinned
   test router used for that inbox.
3. Choose **Linked inbox · Preview → Check for a missed revocation**.
   Select that contact, enter the device ID and router, confirm the check
   and enter your vault passphrase. The check lasts up to seven seconds.
4. When your signature verifies, the original permanently revokes the
   device again and queues notices for affected contacts. Use **Recently
   revoked → Show notice** to update the linked device if it is available.

**No signed revocation received** leaves the approval unchanged. A paused
device stays paused. Try another previously approved contact or revoke
the device yourself. An offline
contact, an older build or a backup from before the inbox grant may have
no usable record. A contact can return only a withdrawal your account
signed for that contact, device and router. The updated contact app saves
an encrypted copy when it receives a withdrawal through the router.
Blocking, removing or unverifying the contact, changing their identity
or enabling a deletion timer discards that copy. If no copy survives,
the check cannot reconstruct the withdrawal.

### Revoke a device link

On the original device, open **Account and Vault → Approve a device or
revoke a link**. Select **Manage device…** beside the lost device.
On clients without the history review shortcut, select **Name or revoke…**
or **Revoke…** for a paused device. Check the full
device ID, enter the original vault passphrase and choose **Revoke
permanently**. The original vault removes that key from its approvals
and refuses to approve it again, even after a restart. Other devices keep
their approvals. This works while the lost device is offline.

If a chat still had shared history when you revoked the link, leave the
original desktop unlocked on the approved router. The next successful
**Sync shared history** for that chat can deliver the signed notice instead
of texts. This also works when checking an inbox with history sync selected.
The linked app verifies the account signature and device ID, closes the
chats and locks the entire link across restarts. It leaves saved copies
on disk. Stopping history sharing for one chat alone never locks a device.

This requires updated clients and a route that was active at revocation.
An offline device or one that never checks may still show its saved
confirmation and history. To lock it manually or clear remaining local
copies after an automatic lock, reopen its saved link. Transfer the signed
notice privately, enter that device's passphrase and choose **Record
revocation on this device**. To get another copy, use **Recently revoked →
Show notice** on the original. The list shows the last 16 revocations.
Older revoked keys remain blocked. **Refresh notice status** reads the
original vault without sending anything. Each device shows how many
contacts still have a pending notice, counting each contact once across
routers. Expand **Review pending contacts** under the revoked device to
see those contacts by local name and full account ID. Use **Next contacts**
and **Previous contacts** to move through pages of up to 16. Check IDs
carefully when names match. Closing the review
clears the displayed list. Opening it again reads the current first page.
If a contact needs the signed notice, use **Show notice** on that same
device row and share it privately with the verified contact.

When the original learns a newer verified route for a contact,
it retries that contact’s pending notices without waiting for the usual
timer. Delivery still requires the approved router. A signed receipt
can clear a notice. Blocking or removing a
contact can also clear it, so zero pending does not prove everyone
received the notice or the device locked.

For an [offline text session](#exchange-offline-texts-from-a-linked-device),
also give the signed notice to the contact. They must apply it separately.
The Linux [router preview](#test-linked-texts-through-one-router) can also
send a signed notice automatically to a verified contact. There is no
remote wipe. Recording the notice manually removes the saved copy and
pending request locally.

After the linked device verifies a notice manually or during history sync,
it keeps an encrypted copy beside its database. Leave the
`withdrawal-….local` file in place. If you restore only `vault.db` on that
installation, the app checks the notice before showing chats. A restored
pending request for the withdrawn key reopens as revoked even if the
old approval has time left.

A full backup from before the notice can still open previously saved
chats offline if it also rolls back or omits that file. Revocation cannot
retract exported data. An older copy of the original vault can also
predate the revocation. Do not use a saved confirmation as proof of
current access.

### Link this device again after revocation

Use this only if you still trust the device and its separate passphrase.
If the device was compromised, use a fresh installation and a new
passphrase instead.

1. On the linked device, choose **Reopen saved link**.
   Check the revoked device ID and account ID. If the link
   still appears active, [record the signed notice](#revoke-a-device-link)
   from the original desktop first.
2. Expand **Link this device again**. Confirm removal of this link’s
   saved chats, drafts and inbox settings. Enter the device passphrase
   and choose **Clear local copies and request a new link**. Clearing
   these copies is permanent, even if you stop before approval.
3. [Approve the new device ID](#link-a-second-device-in-the-app-preview)
   on the original desktop and confirm the account on this device.
   If you close the app, reopen the pending request with the same
   passphrase. The request expires after 15 minutes.

The old ID stays revoked. Share the conversations you want again and
request new inbox permissions separately. Other devices keep their links.

### Link a second device in the Linux preview

Use a current development build of `wbg` on both Linux devices and a
disposable test account. This preview proves the account link and saves
an approval. The second device can read a selected copy and, with separate permission,
exchange [offline texts](#exchange-offline-texts-from-a-linked-device) or
[test a pinned router](#test-linked-texts-through-one-router). The
[saved chat option](#save-linked-texts-in-both-accounts) returns delivered
texts to the original conversation. The desktop can also
[share later updates](#sync-desktop-texts-to-linked-devices) with each
approved Linux device. The linked device cannot
recover the account or approve more devices.
Keep the original vault.

1. On the **new device**, run `wbg device request "$HOME/wbg-link" --qr`.
   Choose a new directory and a separate passphrase. The request lasts
   15 minutes. Use `wbg device show "$HOME/wbg-link" --qr` to redisplay
   it without extending the deadline. For an expired request, start in
   another new directory.
2. On the **original device**, use `wbg vault list` to locate the original
   vault. Close the client and stop its headless service if running.
   Run `wbg device approve /path/to/original-vault --qr`. Scan the request
   as text or paste it at the hidden prompt. Check the full device ID
   directly on the new device and enter it separately. Only type `LINK`
   for your own device. Enter the original vault passphrase here only.
3. On the **new device**, run `wbg device finish "$HOME/wbg-link"`.
   Enter its passphrase, paste the approval, then enter the full account ID
   from the original screen. Use `wbg device show "$HOME/wbg-link"` to
   check both IDs later. Keep this folder separate from your chat vaults.
4. On the **original device**, `wbg device list /path/to/original-vault`
   lists approvals and recent revocations while the client is stopped.
   An approval can appear before the new device finishes. The preview
   stores up to 16 active approvals.
5. To [revoke a link](#revoke-a-device-link), run
   `wbg device revoke /path/to/original-vault --qr` on the stopped original.
   Check the full device ID before typing `REVOKE`. Running the command
   again for that ID reprints its signed notice. If you have the linked
   device, run `wbg device apply-revocation "$HOME/wbg-link"` there and
   enter the notice at the prompt.

Use private terminals. Codes and IDs can remain in scrollback and clipboard
history. Each QR code contains just the request, approval or notice. Compare IDs
independently. Never exchange vault files or passphrases.

#### Update a device list or conversation between Linux terminals

The [same limits](#copy-selected-text-history) apply. Use the CLI on both
ends for a folder transfer. The app uses a text code instead.

1. On the linked device, run `wbg device history-request "$HOME/wbg-link" --qr`.
2. Stop the original client. To send only the device list, run
   `wbg device roster-export /path/to/original-vault "$HOME/wbg-copy"`.
   To add names and IDs without texts, use
   `wbg device contacts-export /path/to/original-vault "$HOME/wbg-copy"`.
   To include recent texts, use
   `wbg device history-export /path/to/original-vault "$HOME/wbg-copy"`.
   To include recent texts for some contacts and just names and IDs for
   others, use `wbg device mixed-export /path/to/original-vault "$HOME/wbg-copy"`.
   Choose a new folder. Provide the request and independently verified
   device ID. Enter verified contact IDs separated by commas when prompted.
   For a mixed update, enter the chats to copy first, then the names-only
   contacts. Include at least one in each list and up to 16 distinct contacts
   in total. Review both lists and type `MIXED`. For a contacts-only transfer
   type `CONTACTS`. For a device list or recent chats alone type `COPY`.
   Enter the original passphrase.
3. Privately transfer the entire encrypted folder to the linked device.
   Run `wbg device history-import "$HOME/wbg-link" "$HOME/wbg-copy"`
   there and type `IMPORT`. Names-only entries preserve any saved texts.
4. Run `wbg device roster-show "$HOME/wbg-link"` to review the last received
   list or `wbg device history-show "$HOME/wbg-link"` to read the first
   chat from the most recent conversation update. Use
   `wbg device history-list "$HOME/wbg-link"` to list saved contacts.
   Select a contact by ID at the prompt for
   `wbg device history-open "$HOME/wbg-link"` to read it or
   `wbg device history-forget "$HOME/wbg-link"` to remove its copy and
   cancel any pending update. Use a private terminal.
   The displayed texts can remain in terminal scrollback.

#### Catch up from the Linux CLI

The [full conversation limits](#catch-up-on-a-full-conversation) apply.
Use private terminals and stop the original client before exporting.

1. On the linked device run `wbg device history-start "$HOME/wbg-link" --qr`.
2. On the original device run
   `wbg device history-export /path/to/original-vault "$HOME/wbg-page"`.
   Paste the request and enter the device ID and a single contact ID.
   Verify both IDs. Type `FULL` to authorize this page of older history.
3. Transfer the encrypted folder privately. On the linked device run
   `wbg device history-import "$HOME/wbg-link" "$HOME/wbg-page"`.
4. Use `wbg device history-continue "$HOME/wbg-link" --qr` with the
   same contact ID for the next page or later changes. Repeat steps 2
   and 3 with a new folder each time. Use
   `wbg device history-page "$HOME/wbg-link"` to read saved texts.
   Page 1 contains the newest 50.

### Sync desktop texts to linked devices

This development preview keeps a **read-only** copy of each chosen
conversation. It includes eligible older and future texts, edits, deletions
and the signed device list. Use disposable profiles. A Linux loopback
TCP test caught up after the original desktop unlocked.
The desktop can see when a linked device checks for changes. The router
sees connection addresses and timing.

If you rename a verified contact on the original desktop, the next
successful history sync for that chat updates the name on the linked
device, even with no new messages. The full account ID stays the same.
For contacts without shared history, use [a contacts-only update](#copy-contacts-without-texts).

First [link each device](#link-a-second-device-in-the-linux-preview) and
choose the same [pinned test router](#test-linked-texts-through-one-router).
Open the original Linux client once to initialize its network identity.
Choose a verified DM with an established session and no deletion timer.

#### Set up shared history in the app

If you created your account on a phone, follow
[Share chats from Android](../wobbegong-android/README.md#share-chats-from-android).
For a Linux account, use the private launcher on the original desktop. The linked
device can use the private Linux launcher or the Android development
WebView in Phone only mode. Use disposable profiles. History sharing
is separate from permission to [receive and reply while the desktop is off](#receive-ordinary-texts-while-the-desktop-is-off).

1. If you requested sync while confirming the link, give the displayed
   request privately to the original desktop and continue to step 2.
   After a restart, use **Reopen pending request** to keep the same code
   and the original 15-minute deadline.
   Otherwise, on a **newly linked device**, choose **Set up shared history**. If
   that shortcut is absent, open **Update devices or read a conversation
   → Catch up on a full conversation**. Enter this device’s passphrase.
   Choose **Request full text history** for one new chat or **Request
   several shared chats** for two to four. For an unfinished transfer,
   select the saved chat and choose **Continue catch-up** instead.
   Send the request privately to your original desktop.
2. On the **original desktop**, compare the full device ID on the approval
   screen and choose **Review sync for this device**.
   If you closed that screen, open **Account and Vault → Approve a device
   or revoke a link**. Choose **Manage device…** beside your phone or
   tablet, compare the full device ID and choose **Review shared chats**.
   Confirm the local review. Under **Share a chat with this device**,
   choose the first verified contact, check the full contact ID and
   choose **Set up sharing**. For a group request, check one to three
   more contacts under **Share more conversations**. Check the device
   ID, each contact and the router key. Enter the router specification
   and request, then confirm again with the original vault passphrase.
   This grants continuing access to the selected chats and the signed
   device list. To start from the verified chat instead, open **Security
   → Linked devices · Preview → Shared history**. Check the preselected
   contact ID, confirm the local review and choose **Set up sharing**
   beside the correct device. Sharing requires separate confirmation.
3. Privately return the encrypted copy to the **linked device**.
   [Scan the copy on Android](../wobbegong-android/README.md#scan-an-encrypted-update) when available or paste it
   under **Encrypted copy from the original device** and choose **Import
   update** within 15 minutes of the request. Use the linked passphrase.
   One encrypted copy includes the first page of each selected chat.
   On Android, [scan the shared router](../wobbegong-android/README.md#scan-the-shared-router)
   from **Show router QR code** on the original desktop before closing
   the copy. Switching between the two QR displays stops automatic
   paging. Reopening the copy starts at part one. Compare the address
   and key before confirming sync or requesting an inbox.
   If any chat already has a full copy on this device, the entire import
   is refused. Request only new chats and update existing ones separately.
   To receive new texts while the original is off, you can now choose
   **Set up 2 inboxes** below the saved chat. The number varies with the
   eligible chats in this transfer. Send the requests to the original
   desktop. There, [review the inbox requests](#review-a-request-on-either-desktop)
   and confirm each chat separately. History sync alone needs no inbox.
4. Keep the original desktop unlocked on that router. On the linked
   device, choose **Sync this conversation** on a saved copy. For a
   group, choose **Review sync for 2 chats** (up to four). This works
   after import, even before you save a router. To choose manually, open
   **Linked inbox · Preview → Sync shared history** and select a saved
   contact marked **shared history**. Under **Sync other shared chats**,
   select up to three more conversations on the same router. Check the
   full contact IDs and router key. For a large transfer, select **Keep
   syncing for up to 30 seconds this time** before entering your linked
   passphrase and confirming.
5. Keep the app open while it fetches pages. The default check lasts up
   to seven seconds. If the original device doesn’t answer within two
   seconds, the app can resend the same sealed request once during that
   check. This keeps the original deadline. With the longer option, each chat normally stops
   when it finishes or waits seven seconds for a page. If you’re unlocking
   the original desktop or expecting a reply from another device, also
   select **Wait for changes**. The app checks again after an unchanged
   page or a timeout. Each chat stops once it catches up on a new text,
   edit or deletion. All selected chats share the same 30-second limit.
   Both choices clear after this request. For several chats, you get
   a summary for each contact.
   To open one unread page with the same passphrase entry, select
   [Read new texts if only one selected chat has them](#find-a-saved-conversation)
   before confirming. Otherwise, choose
   **Read saved copy** to open one conversation or **Select this chat**
   to continue from its last saved page. If one chat is waiting for the
   desktop, the others can still update.

   To receive texts while the desktop is off, choose **Set up inbox for**
   a contact or **Set up 2 inboxes** after sync. The number varies.
   The app selects only chats that finished syncing and need new
   inboxes. A group must share one original desktop and router. The
   form keeps the router you just checked, even if you did not save it.
   Review the full IDs and duration, enter the device passphrase and
   confirm to send the requests. Your desktop and each contact still
   need to approve delivery separately.
6. If history is waiting or only partly saved, choose **Review history
   sync** or **Review sync for 2 chats** (the number varies). This selects
   just those shared chats on the router you used. After a group sync
   through **Sync shared history**, the selection also includes chats
   that failed to sync. Check the IDs and router, enter your passphrase
   and confirm. This follow-up only fetches history. An inbox failure
   alone never selects a chat for history sync.

When you reopen the link, **Unfinished history transfers** groups up
to four partial chats with the same saved history router. Chats without
a saved router still have individual controls. A chat waiting for its
first update may have no partial page to show there.

This refresh works without an inbox and leaves pending replies queued.
The shared history label reflects the last local setup. If the original
desktop stopped sharing, the saved copy stays readable. If a selected
chat is missing local permission or uses another router, the app refuses
the selection before connecting. Try those chats separately.

#### Remember a shared history router

1. Under **Sync shared history**, select one to four shared chats and
   enter the pinned router. Check **Save this router** before entering
   your passphrase and confirming. Each chat that receives a verified
   page saves the address in this device’s encrypted vault.
2. Reopen the link. Under **Shared history**, choose **Review chat** or
   the review button for a group. The app fills in chats with the same
   saved address and router key. To choose a different combination,
   select the chats manually and choose **Use saved router**. Review
   the full contact IDs and key, enter the passphrase and confirm.
   Reviewing the group alone sends nothing.
3. To remove a shortcut, choose **Forget history router** for one chat
   and confirm. This works with the original desktop switched off.
   You keep the saved texts, permission to sync and any inbox settings.

If only some chats have a saved history address, reopen **Shared
history** and choose **Review sync for 2 chats** (the count varies).
Compare the full IDs and choose **Use matching history router** after
checking the address and key. This requires the same original device
and router key for every chat. Conflicting saved addresses disable
the shortcut. If no address is saved, enter the router once for the
group. Review leaves queued replies on this device.

If you saved only the inbox router, unlock the original desktop on
that router. You can use the shortcut as soon as the device saves
the inbox address. With an older daemon, reopen the link to check
for a match. Under **Saved inboxes**, choose
**Review history sync** or **Review sync for 2 chats** (the count
varies). Check the full IDs and router key, choose **Use matching
inbox router**, then enter your passphrase and confirm. This fetches
shared history and keeps queued replies on this device. For one chat,
the form starts with a summary so unread texts stay unread.

This shortcut requires an established, unexpired inbox whose router
key matches the shared history grant. A chat with a saved history
address can join the group if the address and key match. A different
history address takes priority for that chat. Check **Save this router**
only if you want the history shortcut to outlast inbox access.

History shortcuts work independently of inbox expiry. They follow the
current network settings and disappear when you disconnect sharing
locally, remove the chat or replace its grant. After importing a history
transfer, you can keep using shortcuts and setup groups for unaffected
chats. Reopen the link to reload any saved addresses for the imported
chats. With an older daemon you may need to reopen for all shortcuts.
A shortcut cannot restore permission that the original desktop withdrew.

With an active inbox, choose **Check inbox** to retry queued replies or
**Receive only** to keep them queued. Select **Also catch up on the
selected chats**. To fetch a large backlog, select **Keep syncing for up
to 30 seconds this time**. If the original is still unlocking, also
select **Wait for changes**. Enter the device passphrase and confirm.

History and inbox checks run together. The longer history check leaves
the inbox timer unchanged. To listen longer for incoming texts too,
choose the longer wait under **Receive only**. Switching to background
checks clears the history options. If the desktop is offline, the
contact can still deliver new texts to the approved inbox. If the inbox
check fails after the desktop returns a verified page, the app shows
both outcomes. The history update can finish even while an inbox reply
is still pending. Check the inbox again before writing another reply.
History checks run only while requested. The original can see when
checks arrive.

#### Review history access on the original desktop

Open **Account and Vault → Approve a device or revoke a link** and
choose the view that answers your question.

- **Which chats can my phone sync?** Select **Manage device…** beside
  the phone, compare its full ID and choose **Review shared chats**.
  Confirm **Review shared chats by device** with the original vault
  passphrase. The list includes ongoing history permissions across
  all routers. To add a new chat, choose a verified contact under
  **Share a chat with this device**. **Set up sharing** prepares a
  separate form. It requires a request from the linked device and
  fresh approval. Paused devices cannot start new shares.
- **Which devices can sync this chat?** Under **Linked inbox · Preview**,
  choose **Review history access**, select the verified contact and
  confirm with the original vault passphrase. Check each device ID
  marked **History shared**.

Both reviews read local permissions without contacting another device.
A paused device cannot sync. A device with permission may still need to
import its first page or may have disconnected locally.

**Sync requested** means the original accepted a signed history request
from that device for this permission. It does not confirm that the update
arrived or that the device is online. If you see **No sync request
recorded**, open the linked device and sync the chat with the original
online. Then repeat the review. Transferring a first copy alone does
not count. Moving a chat to a new router starts a separate record.

To retry or move one chat, choose **Update sharing** beside it in
**Review shared chats**. Check the device and contact IDs again.

- **The first copy never arrived.** On the linked device, choose
  **Request full text history** again. Approve the request with the
  same router key on the desktop. A retry keeps the existing permission
  and saved router, even if the transfer is lost.
- **The linked device already saved a page.** Select that chat and
  choose **Continue catch-up**. To move the chat, verify the new router
  key before approving **Share history updates**. Approval immediately
  disables the old route for this chat on this device. Import the
  encrypted update, then save the new router on the linked device.

If you need to change keys before the first page arrives, stop sharing
that chat and set it up again with a fresh request.

To stop updates for one chat on one device, choose **Review withdrawal**.
Check both full IDs, then confirm **Stop sharing history** with fresh
consent and your passphrase. Other chats and devices keep their permissions.
Saved copies may remain readable. Live inbox access is separate.

On the linked device, **Disconnect shared
history** removes local permission. Both actions keep existing copies
and leave inbox access unchanged. Use **Remove a saved copy** to delete
the conversation locally. Disconnecting requires a new sharing transfer
before the linked device can sync that chat again.

#### Set up shared history in a Linux terminal

1. On the linked device run `wbg device history-start "$HOME/wbg-link"`.
   If this conversation already has a full catch-up checkpoint, use
   `wbg device history-continue "$HOME/wbg-link"` and select that contact.
2. Close the original client. On the desktop run
   `wbg device history-share /path/to/original-vault "$HOME/wbg-share"`.
   Use a new output folder. Enter the request, full linked device ID,
   contact ID and router specification at the prompts. Check the IDs
   and router key before typing `SHARE`. Approval lasts until withdrawn
   or replaced. A regular `history-export` only authorizes one transfer.
3. Transfer the encrypted folder privately. Within 15 minutes of the
   request, run `wbg device history-import "$HOME/wbg-link" "$HOME/wbg-share"`
   on the linked device. Repeat steps 1–3 for each device and conversation.
4. Reopen and unlock the original desktop on the approved router. On the
   linked device run `wbg device history-sync "$HOME/wbg-link"`. Enter the
   same router specification and check its key before typing `SYNC`.
   The command fetches missing pages for all conversations configured
   on that router. It checks again 15 seconds after each round. Press
   Enter to stop. Add `--once` to finish after one catch-up pass.
5. Use `wbg device history-list "$HOME/wbg-link"` to check local settings
   and `wbg device history-open "$HOME/wbg-link"` to read a conversation.
   The last saved page remains readable offline. After an interruption,
   restart the sync command to resume from the last committed page.

**Stop sharing on the desktop** with the client closed by running
`wbg device history-stop /path/to/original-vault`. Select the device and
contact, then type `STOP`. Blocking, removing or unverifying the contact,
adding a deletion timer or revoking the device also ends authorization.
Previously issued pages and saved copies cannot be recalled.

On the linked device, `wbg device history-disconnect "$HOME/wbg-link"`
stops checks for a selected chat and keeps its texts. Reconnecting needs
a new sharing transfer. Use `history-forget` to remove the local copy too.
Neither local action withdraws the desktop grant. A local setting can
remain visible after the desktop stops sharing.

### Exchange offline texts from a linked device

This Linux CLI preview uses three disposable profiles. Alice has an
original desktop and a linked device. Bob is an existing contact. Alice
and Bob must have verified each other and established a regular DM
without a deletion timer. Restricted profiles cannot participate. An
older confirmed link needs one [device list update](#copy-selected-text-history)
before its first request.

**The exchange lasts 15 minutes from the request.** This development
limit bounds the time an offline contact may miss a revocation. Use
accurate clocks, private terminals and the same development build. Stop
the regular client and headless service for any vault you use here.
Keep each passphrase on its own device. Share only the named encrypted
folders through a private channel. Choose a fresh output folder each time.

1. On Alice's **linked device**, run
   `wbg device chat request "$HOME/wbg-link" request-folder`. Enter Bob's
   verified account ID. Give the request folder to Alice's desktop.
2. On Alice's **desktop**, run
   `wbg device chat approve /path/to/alice-vault request-folder approval-folder`.
   Enter Bob's account ID and check the full device ID directly against
   the linked screen using `wbg device show "$HOME/wbg-link"`. Enter
   `ALLOW` only for the intended device and contact. Give the approval
   folder to Bob. Alice's desktop can now stay off.
3. On **Bob's computer**, run
   `wbg device peer accept /path/to/bob-vault approval-folder`. Enter
   Alice's verified account ID and independently check her linked device
   ID before accepting. Bob sends the first text with
   `wbg device peer send /path/to/bob-vault first-folder`. Give that
   folder to Alice's linked device.
4. On Alice's **linked device**, run
   `wbg device chat read "$HOME/wbg-link" first-folder`, then
   `wbg device chat send "$HOME/wbg-link" reply-folder`. Pass the reply
   folder to Bob. Bob reads it with
   `wbg device peer read /path/to/bob-vault reply-folder`.

Enter text only at the hidden prompt. Each line can contain up to 2,048
UTF-8 bytes. Use `chat show` or `peer show` with the same profile directory
to see up to 50 recent texts in local processing order. They stay separate
from the regular DM timeline. Terminal scrollback can retain displayed
texts. A successful export says nothing about delivery. If writing the
folder fails, use `chat retry` or `peer retry` with the profile directory
and a new folder before sending another message. A retry reuses the last
encrypted packet. Importing the same packet twice fails.

To end access early, [revoke the link](#revoke-a-device-link) on Alice's
desktop. Bob runs `wbg device peer revoke /path/to/bob-vault` and enters
Alice's account ID, device ID and signed notice. Apply the notice on
Alice's linked device too if it is available. **Until the notice arrives
or the session expires, the offline endpoints can still exchange texts.**
Expiry relies on local clocks. Restoring an old vault can undo recorded
state. This preview has no automatic delivery or remote wipe.
Start a new request after expiry for another exchange.

#### Transfer a code between Linux and Android

To show an encrypted offline packet to a nearby Android phone, open a
terminal in a private directory. Use a new output filename for each
packet. For example, after the original device approves a request,
show the approval to the contact’s Android phone.

```sh
umask 077
set -C
wbg device to-code approval-folder --consent --offline-qr approval > approval.html
```

Open the saved page locally in a browser. It contains the encrypted
packet as QR images and needs no scripts or network. Keep it private.
On the phone, select the matching action in **Offline texts · Preview**
and check the contact and device IDs before scanning.

| Folder contents | Option after `--offline-qr` | Android camera action |
| --- | --- | --- |
| Linked device’s request | `request` | **Scan offline request** on the original phone |
| Original device’s approval | `approval` | **Scan offline approval** on the contact’s phone |
| Encrypted message or retry | `text` | **Scan offline text** on the receiving phone |

Scroll down one part at a time. Keep the camera open until it collects
all parts. The selected label tells the scanner which form to fill.
The vault checks the packet when you confirm. Close the page and remove
the private file after transfer. The page may remain in browser history
or backups. If the packet exceeds 16 parts, use a private file instead.

For the [private Android preview](../wobbegong-android/README.md#exchange-offline-texts-on-a-linked-phone),
convert a request, approval or text folder to one encrypted line. Use a
private directory and a new filename. Transfer the entire line privately.

```sh
umask 077
set -C
wbg device to-code request-folder --consent > request.txt
```

For the reverse direction, save the phone's line in a private file and
convert it to a new folder. Pass that folder to the corresponding
`chat` or `peer` command above.

```sh
wbg device from-code reply-folder --consent < reply.txt
```

Conversion opens no vault. The receiving command checks the sender and
session. Never put a code in a command argument. Keep device enrollment
codes, signed revocation notices and regular DM codes in their own flows.

### Test linked texts through one router

This Linux development preview uses the same three disposable profiles,
verified contact and 15-minute limit as the [offline exchange](#exchange-offline-texts-from-a-linked-device).
Wait for any previous grant to expire. Stop the clients using these
profiles. Use private terminals. Live text is visible as you type and
may stay in scrollback. Linux loopback TCP delivery passed on a test VM.

For a single-host trial, start a separate [test router](../../docs/ROUTER_LINKS.md#keep-router-storage-separate-from-chat)
with `wbgd --relay --data-dir "$HOME/wbg-test-router"`. On that same host,
run `wbg --data-dir "$HOME/wbg-test-router" router status` and check
`relay_peer_spec`. Enter the complete `127.0.0.1:port#key` at each router
prompt. Check the public key and account and device IDs independently
before typing `LIVE`. The router sees connection addresses and timing.
Default builds allow only IPv4 loopback. Disposable Linux builds with
`experimental-remote` also accept private IPv4 addresses. Offline, strict
forwarding and managed profiles cannot participate. Saved-only and
relay-only profiles require the exact saved router.

1. On Alice's **linked device**, run
   `wbg device chat request-live "$HOME/wbg-link" request-folder`.
   Enter Bob's verified account ID. Transfer the encrypted folder privately
   to Alice's original desktop.
2. On **Alice's desktop**, run
   `wbg device chat approve-live /path/to/alice-vault request-folder approval-folder`.
   Confirm Bob's ID and Alice's linked device ID. Give the new encrypted
   folder to Bob. Alice can close the original vault.
3. On **Bob's computer**, run
   `wbg device peer accept-live /path/to/bob-vault approval-folder`.
   Check Alice's account and linked device IDs.
4. Start `wbg device chat live "$HOME/wbg-link"` on the linked device and
   `wbg device peer live /path/to/bob-vault` on Bob's computer. Bob sends
   the first line. Wait for **Delivered** before sending another line in
   that direction. A receipt confirms storage on the other device.
5. Enter `/quit` to close the tunnel. Reopen the same command before expiry
   to retry an unconfirmed text. The sender retries every four seconds
   while connected. A duplicate prompts another receipt without storing
   another copy. Use `chat show` or `peer show` to check the last 50 texts
   in this session. They stay separate from ordinary DMs.

To [revoke a device](#revoke-a-device-link), revoke the link on Alice’s
desktop. Keep Alice’s regular Linux client unlocked on the approved
router. Both accounts need a verified route through that router.

- **While Bob’s terminal is open**, it checks for a signed revocation
  every 12 seconds in both temporary and saved chats. These checks let
  Alice’s desktop infer when Bob’s chat is active. On receipt, Bob’s
  terminal blocks that device, cancels pending copies and ends the chat.
- **While Bob is offline**, Alice’s regular client keeps the notice queued.
  Bob can receive it by unlocking his regular client on the same router.
  Once applied, the notice prevents use of the old approval even if Bob
  never opened it. Blocking or removing the contact cancels retries.

**A missing reply does not confirm that the device is still approved.**
If the desktop is offline, a route is unavailable or delivery fails,
the chat can continue until a notice arrives or the 15-minute grant
expires. A Linux loopback test verified delivery to an active terminal
and another covered a locked contact reopening the client. For immediate
manual action, give Bob the signed notice privately. Bob closes the chat
and runs `wbg device peer revoke` as in the
[offline exchange](#exchange-offline-texts-from-a-linked-device).
Apply the notice separately on the linked device if available. Keep real
accounts out of this trial.

### Receive ordinary texts while the desktop is off

This Linux development preview lets Bob send from his regular conversation
with Alice. Alice can receive and reply on a linked device while her
original desktop is off. **Use disposable accounts only.** A Linux TCP
test verified both directions with the original locked and checked each
text appeared once after unlock. The [GrapheneOS emulator test](../wobbegong-android/README.md#test-a-direct-connection-between-disposable-guests)
also used an independent guest with the original app closed.

In a [24-hour Linux test](../../crates/wbg-daemon/README.md#test-a-day-with-the-original-desktop-powered-off),
both of Alice’s virtual machines were powered off for a full day.
Her linked device then received Bob’s queued text and a new one.
Bob confirmed her reply before Alice started the original desktop.
Both desktops showed each text once. This used **24 hours + 15 minutes**
and four guests on one host. A physical phone and independent computers
still need the same full-day check.

When Alice’s desktop receives a verified copy of her reply, it shows
**Sent from a linked device** beside the timestamp. This label appears
only on her original desktop. It does not identify a specific phone or
tablet. Bob’s conversation shows the usual message.

Use the [three profiles and pinned test router](#test-linked-texts-through-one-router).
Wait for older grants to expire. Verify the account IDs, device ID and
router key independently. Approve each device and contact separately.
Existing saved chats do not grant this access.

If several texts are waiting, Bob’s client sends the next one as soon
as it verifies a receipt from that linked device. Each device catches up
in order at its own pace. A lost receipt can cause another delivery
attempt. The linked device keeps one copy, and only the original desktop
can confirm delivery for the regular conversation.

Choose **15 minutes** (default), **24 hours** or **24 hours + 15 minutes**
for ordinary inbox access. The last option leaves a full day after the setup window.
Use it only when all three profiles support it. For example, a request
at 09:00 must be accepted before 09:15. The longer option ends at 09:15
the next day, while the 24-hour option ends at 09:00.

Use the same option on the linked device, the original and the contact’s
desktop. All three steps must finish within 15 minutes. Access runs from
the original request and never renews automatically. A device that misses a
revocation may keep receiving messages until expiry. If setup times out
during a longer grant, [renew the inbox](#renew-a-linked-inbox).
Use the short option when trying the setup for the first time.

#### Share linked replies while the original is off

Alice can send Bob a reply from her phone and see it on her tablet
before her original desktop returns. Bob’s regular desktop delivers an
encrypted copy to each participating device. Each inbox can allow
sharing for **15 minutes**, **24 hours** or **24 hours + 15 minutes**
from its request. Upgrade all participating clients before using the
longer sharing options. Existing approvals keep their original scope.

1. Link both devices separately. After adding the last device, refresh
   each device’s list from the original. If a device already has shared
   history, [sync one shared chat](#set-up-shared-history-in-the-app)
   while the original is online. A successful sync includes the signed
   device list even when there are no new messages. Otherwise, transfer
   a fresh [device list](#copy-selected-text-history) using **Device list
   only**. Choose **View saved device list** and verify the device IDs.
2. [Set up an inbox](#set-up-the-linked-inbox-in-the-linux-app) for Bob
   on each linked device using the same pinned router. Choose a duration
   marked **+ share linked replies**. To compare IDs while setting up or
   renewing an inbox, choose **Check devices before sharing replies**.
   Unlock the local copy with the linked device’s passphrase. The list
   may be out of date. If it differs from the original, leave sharing
   off and update it first. **Back to inbox review** keeps the selected
   chats, router and duration. Confirm again before sending the request.
   For each request, the linked device,
   Alice’s original desktop and Bob’s desktop must select the same option
   within 15 minutes. For an existing inbox, use a
   [renewal](#renew-a-linked-inbox). Selecting the ordinary option on
   renewal stops sharing for that inbox once confirmed.
3. Once both inboxes are active, Alice can close her original desktop.
   Bob keeps his regular desktop unlocked on the router. Send a reply
   from Alice’s phone. The phone can disconnect after Bob receives it.
4. On the tablet, choose **Receive only** for Bob to collect the reply
   without sending queued drafts. Check the saved chat. The tablet shows
   **You · Another linked device** beside a verified copy of the phone’s
   reply. This leaves the unread count unchanged.

The label stays on the receiving device after restart. A history update
alone cannot add it. If history arrives first, receiving the matching
signed copy adds the label without duplicating the text. Editing the
text on the original desktop removes the label on the next update.
**You** alone does not identify which device sent the text. Older
copies may lack the label.

Check the saved conversation on either linked device to see whether
reply sharing is still waiting for setup or allowed for this inbox.
The label describes this device’s permission. It cannot tell you whether
another device is online or has received a copy.
If no copies arrive, ask Bob to [compare the two accepted inboxes](#review-delivery-devices)
on his desktop.

Sharing ends at the earlier deadline, including for queued copies. For
example, if the phone has access until 09:00 tomorrow and the tablet
until 09:15 tomorrow, both can exchange copies until 09:00. The tablet
can still receive ordinary texts for the last 15 minutes. Delivery requires
the same signed device list, contact and router key.

#### Resume replies after a device list change

When a linked device learns that you added or revoked a device, an inbox
with reply sharing pauses sends and retries. **Receive only** still works.
An ordinary inbox keeps its existing permissions. Messages already in
transit can still arrive. A device or contact that misses a revocation
may continue using an old approval until it expires.

1. On each remaining device, sync one shared chat with the original and
   choose **View saved device list**. Compare the full device IDs. If the
   list matches, continue to step 2. For a device without shared history,
   or if the sync did not update the list, choose **Request an update**.
   On the original desktop or Android phone, choose **Manage device… →
   Prepare device list update**.
   Compare the full device ID. The form selects **Device list only** and
   clears any previous request, contacts and passphrase. Scan the new
   request on Android or paste it. Enter your passphrase and choose
   **Create encrypted copy**.
   [Transfer the copy privately](#copy-selected-text-history) to that
   device and import it.
2. For a lost device, also send the [revocation notice](#revoke-a-device-link)
   to your contacts. On the linked device, choose **Review affected inboxes**
   after sync, import or reopening the link.
   This clears the search and lists paused chats first without opening
   their messages. To renew a subset, use **Find a saved conversation**
   to match at least two paused inboxes in one group. Open **Renew
   paused inboxes through original device** or **Renew paused inboxes
   by code**. Groups of three or more also offer the picker without
   a search. Select up to four IDs and choose **Review**. Changing the
   search or device list invalidates the review.

   For two to four paused chats with matching
   history and inbox permissions, choose **Review renewal for 2 paused
   inboxes** (the number varies). Verify the full IDs, router and
   duration. Reply sharing defaults to off. The request goes to your
   original device after confirmation. Each contact approves separately.
   For chats without shared history, development builds offer **Review
   private renewal for 2 paused inboxes** when two to four affected
   inboxes use the same router key and compatible addresses. Compare
   the full IDs and choose the router. If you want reply copies again,
   check the updated device list and choose **Request sharing again**
   for the selected duration. Confirm, then [show each private code](#use-private-renewal-codes)
   to the original device. The app does not send these codes automatically.
   Unaffected chats, pending renewals and queued replies stay out of
   both reviews. To renew separately, choose **Renew this inbox**.
   For unsent drafts, choose **View queued replies** and
   **Renew and keep unsent replies** before the old deadline.
3. If a reply is awaiting a receipt, open **View queued replies** and
   choose **Check for receipt · Receive only**. The previous approval
   can still receive a receipt while sending is paused. If the receipt
   is missing, [sync shared history](#set-up-shared-history-in-the-app). If the exact
   text appears on the original desktop and the app offers **Stop retry…**,
   review it and stop that retry before renewing. Without a receipt or a
   matching synced copy, the reply stays unresolved until expiry. Check
   with the contact before resending.
4. [Complete renewal](#renew-a-linked-inbox) on each affected device.
   Choose a sharing option again if you want copies. Review retained
   drafts and choose **Check inbox** when ready to send.

#### Find a saved conversation

On a linked Linux desktop or a phone in **Phone only** mode, enter the
device passphrase. Press Enter for the directory with messages hidden,
or choose **Read saved activity** to open the oldest new text or unseen
reply from another device. If several chats have updates, choose a chat
first. You can use this offline even if you received no alert.

To start a message without opening saved texts, choose **Write a
message** at sign-in. Search by name or ID, check the full ID and
access deadline, then choose **Write a message** beside that contact.
You can write offline. On a linked Android phone, you can scan a
router QR code after typing in the blank composer. Leave the address
empty until you scan. Confirm the router, message and passphrase
before sending. Search results group chats needing setup, renewal
or a pending reply review under **Before you can write**. If no
ready chat matches, this section opens automatically. For a new
contact, enter the full verified ID to open inbox setup. On Android,
you can also clear the search and choose **Scan one contact ID**.
A full ID matches the exact account, even if another contact uses
the same text as a display name. Verify the ID before continuing.
If you add a chat after restarting, check the new inbox to [group
chats on the same router](../wobbegong-android/README.md#check-a-linked-inbox-with-the-desktop-off).
Scanning a contact ID alone cannot verify the router.

On a newly linked device with no contacts, **Write a message** and
**Review inboxes for new texts** both open a blank request for a
verified contact ID. To bring over
earlier texts, choose **Review shared history** instead. If no chat is
shared yet, enter the linked passphrase again and choose **Request full
text history** or **Request several shared chats**. Pressing Enter moves
to the options without opening a message. If an update is pending, use
**Continue pending update** to finish the existing transfer.

Choose **Review inboxes for new texts** at sign-in to prepare a
**Receive only** check. The device groups up to four ready inboxes
when the vault verifies the same router key. Conflicting saved addresses
stay separate. If several groups appear, choose one by full contact ID.
Check the router address and supply it if needed. Connecting requires
fresh consent and the device passphrase. The default summary leaves
messages unread and the check leaves replies queued.

In Android Test `d5d1a9a622b7` and Linux builds from the same source,
you can choose across suggested groups of compatible chats. Open
**Choose up to 4 of 5 inboxes** (the total varies), search by name or
ID and check the full IDs. Selected chats stay visible as you search.
Tap **Review** to check the selection before connecting. For shared
history and first inbox setup, only chats from the same original
device with the same verified router key can appear together.

In newer source builds, reopen the saved link and choose **Set up
more inboxes** to request delivery for additional shared chats.
This option appears once you have an inbox or a pending request.
Complete any outstanding encrypted update first. Select up to four
chats in one group, compare the IDs and click **Review**. Confirm
the router and duration with your linked passphrase. The original
device and each contact approve delivery separately. Chats you leave
out keep their existing history access.

After **Review shared history**, the sync result counts completed
chats in a group of more than four. Finish any partial transfers
first, then choose **Review next 3 shared chats** (the count varies)
or **Review last shared chat**. The review skips completed chats and
requires a fresh passphrase and consent. Switching to a different
group or router, or signing out, starts a new count.

When one chat is ready and another is waiting for approval, sign-in
lists them separately. Choose **Review 1 inbox** for the ready chat or
**Wait for setup** beside the IDs still waiting. If only one setup
group remains at sign-in, its review opens directly. For several setup
groups, look under **Finish inbox setup**. Check the router and confirm
to wait up to 30 seconds. Expiring access removes a choice without
opening another chat.

For a pending renewal, choose **Review 1 confirmation** or a group
of up to four renewal requests made together. When another inbox is ready,
sign-in lists it separately. Choosing a confirmation leaves the other
inbox unchecked, even if both use the same router.
Compare each contact ID and check the router, especially
if the old inbox address expired. Confirm with the linked passphrase
and choose **Check for confirmation**. Receiving new texts after renewal
is optional. Both choices keep drafts queued. Use **Pending inbox
renewals** to review older requests or device list changes individually.

If you closed the app after sharing history and before requesting your
first inbox, choose **Review inboxes for new texts**. Compare the full
IDs and choose **Review setup** for up to four chats from the same
original device and router. Keep the original device unlocked, check
the router and duration, then confirm **Send new inbox request** with
the linked passphrase. The original device and each contact must approve.
Use **Set up new inboxes** for contacts without shared history.

To catch up on previously shared chats without a live inbox, choose
**Review shared history** at sign-in. The review opens offline. If
several groups appear, choose one by full contact ID. A group contains
up to four chats from the same original device and router key.
Unlock that device, check the address and confirm **Sync shared
history** with your linked passphrase. The default summary keeps
messages unread and replies queued.

When several chats match your choice of new texts or linked replies at
sign-in, compare their full IDs and choose **Select chat**. Only chats
with that kind of unread update appear in this list. You can still find
other conversations in the directory.

When several chats have updates, **Find unread chats** clears the search
and shows only chats with unread texts or unseen replies from another
device. To retain an existing search, check **Unread only** in the
directory. You can also choose **Read oldest update** directly from
ordinary search results. Compare the full contact ID, enter this
device’s passphrase and tap the first read button or press Enter.
The oldest update in that chat opens first. **Back to conversations**
keeps the filter and search. Clear **Unread only** to show all chats,
including chats with queued drafts but no new messages.

To return to [drafts on this device](#queue-a-reply),
choose **Review queued replies** at sign-in. If only one chat has
pending replies, you can review them immediately without connecting.
If several do, Android Test `7dbd6bf57fde` and the next Linux build let
you search **Pending replies** by local name or account ID.
A full account ID matches only that ID, even if
another contact uses it as a name. While searching, each result offers
only **View queued replies**. Clear the search to restore the other
actions. Check the ID and deadline, choose **View queued replies** and
confirm with your device passphrase. A pending renewal
must finish before you can review that chat. Reviewing leaves incoming
messages unread. Changes, sending and retries require fresh confirmation.

If every reply in this chat is unsent, choose **Check for new texts ·
Receive only** to see whether anything arrived before you send. Check
the full contact ID and router, leave **Show the summary only** selected
and confirm with your device passphrase. The drafts stay queued and
incoming texts stay unread. Choose **View queued replies** to return to
the drafts.

If this queue has no saved address, open **Enter router for these
replies**. Enter the loopback test router’s address and public key or
scan its QR code on Android. You can check for new texts here too.
To send unsent replies, choose **Review send**.
Check the contact ID, router and exact replies before confirming.
**Keep queued** clears the address. If a reply is awaiting a receipt,
choose **Check for receipt · Receive only** under the entered address.
Confirm that check before deciding whether to retry.

Choose **Reopen last chat** to return to the
latest saved page of the conversation you last opened on this device.
This works offline even when the chat has no new texts. The encrypted
vault remembers the contact ID. A background delivery or an import
that does not display messages cannot change the selection. If you
removed that chat or have yet to open one, the directory opens with
the search cleared. If the link is empty, you can continue a pending
transfer or choose how to set up the first chat.
The shortcut sends no read receipt and never retries a reply.

To find a message without changing your reading position, select the
chat and check its full ID. Expand **Search messages in this chat**.
Enter a word or phrase of up to 256 UTF-8 bytes and the device
passphrase. Choose **Search saved messages**. The device searches
the saved text of this conversation, including replies from your
other devices. Punctuation matches literally. The router and original
desktop can both be offline.

Results show up to 50 matches at a time, newest first. Reenter your
passphrase for **Older matches** or **Newer matches**. Search keeps
unread reminders and **Reopen last chat** unchanged. Closing search
or switching contacts clears the phrase and results. Messages that
have yet to sync, queued drafts and attachments are excluded.

Expand **Choose which kind of update to read** for two more options.
Choose **Reopen and read new texts** to go straight
to the first new text when only one chat has new texts. The reader opens
the saved page containing that text, including surrounding messages.
If several chats have new texts, the app lists them and waits for you
to choose. If there are none, it opens the directory without a message.
This shortcut works with the router disconnected.

If you share replies between devices, choose **Reopen and read linked
replies** with the same device passphrase. When just one chat has unseen
replies from your other devices, the reader takes you to the oldest one
and shows the surrounding page. Opening it clears reminders for that
page on this device, including incoming texts. Unread incoming texts in
other chats stay untouched. If multiple chats have unseen linked replies,
choose **Select chat** and check the contact ID first. When a chat
matches your reading choice, the hint above the passphrase field tells
you what Enter will open. Enter the device passphrase and press Enter to
read the oldest matching update. This works offline and sends no read receipt.

To keep messages hidden, use **Reopen saved link**. This also renews
an expired link request.

In the linked inbox preview, reopen the link to see which chats have
new texts on this device. Choose **Select chat**, check the full ID
and enter the device passphrase. **Read new texts** opens the page
containing the oldest unopened text and takes you to the first **New**
label. If more texts remain, **Continue in this chat** at the end of
the page takes you back to the passphrase field. The page stays open.
Enter the passphrase and press Enter to continue from the oldest unread
activity in this chat, including unseen replies from your other devices.
Choose **Read new texts** to follow incoming texts only. **Read saved
copy** opens the latest page. Changing the chat in the drop-down list
clears the Enter shortcut.

At the end of a saved page, **Select next unread chat** shows the
next contact with new texts or unseen replies from your other devices
in saved conversation order. It wraps back to the first contact when
needed. Selecting it clears the old page and passphrase. Check the full
ID, enter the device passphrase and press Enter to read the oldest
update. You can also choose **Read new texts** or **Read linked replies**.
When the selected chat has both, **Read oldest activity** starts with
whichever came first. Other
chats keep their reminders. The directory shows both counts separately.
**Continue in this chat** also works when only linked replies remain.

For one chat, choose what to display under **After this check** when
using **Sync shared history**, **Receive only** or **Check inbox**.

- **Open latest messages** normally shows the most recent 50 texts.
- **Read oldest activity** starts on the page with the first unread text
  or unseen reply from another device, including messages saved before
  this check. If none remain, the chat stays closed. Use **Browse saved
  pages** and then **Newer saved texts** to continue offline.
- **Show the summary only** keeps both kinds of reminders on this device.
  In a single or grouped summary, choose **Read oldest update** to start
  with the first unread text or unseen reply in that chat. Choose
  **Read saved copy** to start at the latest page. Both options require
  a fresh passphrase before displaying the saved messages.

**Check inbox** can still send queued replies. Choose **Receive only** to
leave them queued. Each choice applies once. When a group retry narrows
to one chat, the form defaults to a summary. A follow-up wait or history
sync from a summary or oldest activity check also defaults to a summary.

When you select two to four chats for **Sync shared history**, **Receive
only** or **Check inbox**, choose what to display under **After this check**.
The default is **Show the summary only**. To open a saved page with the
same passphrase entry, choose one of the following options.

- **Read new texts or linked replies if only one selected chat has activity**
  opens the oldest page with either kind of reminder. If one chat has a
  new text and another has an unseen reply, both stay closed.
- **Read new texts if only one selected chat has them** opens the page
  with the oldest unread incoming text. Choose **Go to first new text**.
- **Read unseen replies from my other devices if only one selected chat
  has them** opens the page with the oldest unseen linked reply. Choose
  **Go to first linked reply** and look for **You · Another linked device**.
  Incoming texts in other chats do not affect this choice.
- **Read oldest activity in** followed by a contact’s name or ID opens
  that chat even when several have updates. Check the full ID before
  confirming. If the chosen chat has no unread texts or unseen linked
  replies, all chats stay closed.

All four options include messages saved before the check. Other chats
keep their reminders. Each
page holds up to 50 messages. Opening it clears both kinds of reminders
for that page on this device. The choice resets after each check. When
receiving after renewal, only a confirmed inbox with a successful check
can open automatically.

If the opened chat spans several pages, **Browse saved pages** keeps
your place and selects that chat in the offline reader. Page 1 holds
the newest saved texts. Choose **Newer saved texts** to move toward it.

After **Check inbox** or **Receive only**, use **Reply in this chat**
below the opened messages to keep that page above a blank draft.
**Wait for texts** prepares a receive-only check for the same chat
with the next result set to summary only. These controls appear when
that inbox is ready to send and has no pending reply or renewal. Both
keep the router you just checked. Verify the contact ID and router,
enter the device passphrase and confirm. Other inboxes and queued
replies stay separate.

The encrypted vault keeps these counts across restarts. Incoming live
texts count immediately, including background copies. The first history
sync for a chat can take several pages. It skips reminders for old
history. Once it finishes, incoming texts first seen in later updates
count as new, even if they were sent earlier. Edits, duplicate copies
and your own replies from another device do not raise the count.

Opening a single chat or importing an encrypted update shows **New**
beside incoming texts you just opened. **Read new texts** takes you to
any that are still on older pages. Opening a saved page sends no read
receipt and leaves your other devices' reminders unchanged.

If you enabled [linked reply sharing](#share-linked-replies-while-the-original-is-off),
the directory lists new verified replies from your other devices separately.
Choose **Select chat**, check the full contact ID, enter your device
passphrase and choose **Read linked replies**. The reader takes you to
the oldest unseen reply, marked **You · Another linked device**. Repeat
if a count remains. Closing the app before opening the page keeps the
reminder. Opening the page clears reminders for the messages on it.
Replies already in your saved history do not trigger a new reminder.

If you closed the app before setup finished, reopen the link and look
for **Finish inbox setup**. After both approvals, choose **Review inbox
setup** or **Review setup for 2 inboxes** while your contacts are online.
Check the full IDs. You can check up to four inboxes on the same pinned
router together. Any that still need setup stay on the list.

If a contact is still accepting, select **Wait up to 30 seconds for
setup** and keep the app open. Each inbox stops listening shortly
after setup arrives, even if the contact has sent no text. The result
shows how many checks finished and how many inboxes are ready. Use
**Wait for setup · 1 inbox** (the count varies) to review only the
inboxes still waiting on that router. Confirm again to start listening.
This leaves queued replies on the device. History sync, background
checks and waiting for new texts are separate choices.

Chats on one router can have different approval deadlines. You can
check for incoming setup together. Under that check, use **Review
request retry** for a request still inside its approval window or
**Renew missed setup** for one that missed it. Check the names above
each button and verify the contact IDs in the form before confirming.

If your original desktop missed several requests, unlock it and reconnect
it to the shared router. Under **Finish inbox setup**, choose **Review
retry for 2 requests** (the count varies). This appears for requests with
the same shared route, duration and deadlines. Check each ID and the
router key, deselect any requests already received, then enter your
passphrase and confirm. Each transfer can succeed or fail independently.
Retrying keeps the original approval and access deadlines. After the
approval deadline you can still check for approvals given in time.

For a private request, **Use matching inbox router** can reuse an address
from another confirmed inbox after you reopen the link. Compare the full
address and key with your invitation before choosing it. The vault must
match every selected request to that router key. Conflicting saved
addresses prevent the suggestion. This works for recovering private
codes before the approval deadline and for **Receive only** while
setup is pending. Choosing the address clears the passphrase and
consent. It neither starts a connection nor saves another router.

If **Use matching history router** appears, compare the displayed address
and key, then tap the button to fill the router field. This option requires
the same saved history address for every selected chat and a matching
inbox key for each request. This also works if you reopened the app
after **Renewal confirmed** but before setup arrived. If the history
router changed to another key, enter the verified inbox router instead.
Confirm **Receive only** with this device’s passphrase. Queued replies
stay on this device. Syncing history or saving the address for future
inbox checks requires a separate choice.

For individual options, expand **Find a saved conversation**. Search by
name or any part of the contact’s account ID. Check the full ID when
names match. Actions apply to that contact alone unless the button
lists a number of inboxes.

In the linked inbox preview, the list shows local access deadlines
even if you never saved a router. An inbox without a saved chat
appears by full ID. **Waiting for setup** means this device has yet
to receive a verified setup packet or text.

For a new inbox, the original desktop and your contact must both approve
within 15 minutes. The app shows that deadline separately from the end
of day-long access. If the request never reached your desktop, check
the full ID in the saved conversation list or on the saved page.
Both views update the available actions when the deadline passes.
Leaving a chat open never resends a request.

- With two or more pending inboxes, click **Choose pending inboxes**
  under **Finish inbox setup**. This clears the previous search and
  filters. Compare the full IDs and select up to four in one group,
  even if a chat has no saved name. Opening this list sends nothing.
  Choose **Review** to wait for approvals. Compatible requests also
  offer recovery or retry for just the selected chats.
- Before the deadline, choose **Review request retry** to resend one
  request over its matching shared history route. Check the router and
  original duration, then enter the device passphrase and confirm. To
  pass the code privately instead, choose **Review private request code**
  and enter the original inbox router. This also works without shared
  history. Neither option extends the deadline.
- To recover multiple private codes, reopen **Finish inbox setup** and
  choose **Review 2 private request codes** (the count varies). You can
  recover up to four requests together for saved contacts without shared
  history. They must have the same router key, duration and deadlines.
  Check every ID, enter the original router and confirm with this device’s
  passphrase. **Get selected private codes** prepares the existing
  requests locally. Choose **Show private request** for each contact.
  If a request changed or expired, reopen the link and review the
  remaining contacts. A failed retry never creates a new request.
- After the deadline, check whether both people approved in time. If
  either missed it and the longer access window is still open, choose
  **Renew missed setup**. With shared history on the same router, this
  selects that contact in **Send renewal request**. Follow the
  [renewal steps](#renew-a-linked-inbox) and get both approvals within
  15 minutes. Without a matching route, use the
  [private renewal codes](#use-private-renewal-codes). Once access
  expires, reopen the link and request a new inbox instead.

If several chats missed approval, open **Finish inbox setup** and choose
**Renew missed setup for 2 inboxes** (the count varies). You can select
up to four waiting chats with the same shared route, original duration
and deadlines. Leave out contacts who approved in time. Check their
inboxes first if you’re unsure. Choose a new duration, verify the IDs
and router key, and confirm with the device passphrase. Each contact
can approve separately. Access changes only when the phone verifies
that contact’s confirmation.

For chats without shared history, choose **Renew missed setup privately**
under **Finish inbox setup** or select the affected chats under **Wait
for inbox setup** in search. Choose up to four with the same router key,
duration and deadlines. Confirm the new duration and show each private
request to the original device. The original device can send each
approval to its verified contact. If the contact has no active inbox,
they must review the device and choose **Start inbox and confirm**.
Checking the list or preparing codes sends nothing.

If you close the app before showing the codes, reopen the saved link.
In the next build, **Finish inbox setup** shows **Review 2 private
renewal codes** beside the confirmation check while the original
requests and the new approval window are still active. Check the full
IDs, especially for contacts with the same name. Use **Review private
renewal code** for one chat. If everyone already approved, check for
confirmations instead. For other pending requests, follow the
[private renewal steps](#use-private-renewal-codes).

If both approved in time or you see **Renewal confirmed**, choose
**Review inbox** in the directory or **Check this inbox** on the saved
page while your contact is online. If you missed
the first minute, ask your contact to [retry setup](#retry-missed-inbox-setup)
and check again. The original desktop can stay offline for this step.

- **Read oldest update** prepares the reader for the first unread text
  or unseen reply from another device. The first read button matches
  Enter. You still need this device’s passphrase.
- **Select saved copy** opens the local reader. Enter the device
  passphrase and choose **Read saved copy** to see messages offline.
  **Back to conversations** clears the reader and keeps your contact
  filter. Import or clear any pasted update first.
- **Search this chat** opens the selected conversation’s offline search
  form with a blank phrase and passphrase. Check the full ID before
  searching. Opening the form leaves messages hidden and reminders intact.
- **Set up this inbox** prepares a request for a saved contact without
  inbox access. If you share history, you can send the request to the
  original desktop. Otherwise use the private code. Both the original
  and the contact must approve.
- **Set up 2 inboxes** prepares a group of two to four eligible chats.
  After reopening the link, these may come from different transfers
  through the same original desktop and router. Review the full IDs
  and uncheck anyone you want to leave out. If only some chats have
  the address saved, compare the key and choose **Use matching history
  router** when offered. Otherwise check or enter the router. Confirm
  with the device passphrase. The shortcut itself sends
  nothing. Each contact still decides independently.
- **Write a message** opens a blank draft for an active inbox without
  reading past messages. It appears after setup when no reply or renewal
  is pending. Check the contact and router before sending.
  If only the history router is saved, reopen the link and look for
  **Use matching history router**. Compare the address and key, then
  tap to use it for this contact. Your draft stays in place. Choose
  whether to send now or queue it, then enter your passphrase and
  confirm. The original desktop can stay offline.
- **Wait for texts** prepares a receive-only check for this contact alone,
  even if other contacts share the saved router. Confirm the contact and
  router, then keep the app open for up to 30 seconds. Without a saved
  router, choose **Receive only**, enter the router and select the longer
  wait if needed.
- **View queued replies** appears beside a pending reply’s deadline.
  Check the router and confirm with the device passphrase to review
  the local queue without connecting or retrying delivery.
- **Review inbox** prepares a check. Enter the pinned router if the
  field is empty. Confirming the check can retry pending replies.
- **Review setup for 2 inboxes** starts the same receive-only review
  with the selected contact first. Uncheck any others you want to skip.
- **Check for receipt · Receive only** selects just this contact when
  the first reply is awaiting a receipt. The summary leaves new texts
  unread and later drafts queued. For drafts alone, use **Receive only**.
- **Renew this inbox** prepares a [renewal](#renew-a-linked-inbox)
  for an established inbox with no pending reply. Select the duration
  again. A shared chat offers to send the request through its router.
  Otherwise, give the signed request code privately to the original.
- **Check for confirmation** stays available until the renewal deadline,
  even if the original inbox has expired.
- **Review history sync** appears when the original shares this chat.
  Enter the pinned history router if you have not saved it. Confirm while
  the original is online to catch up without retrying inbox replies.

Searching and selecting stay on this device. Before connecting, review
the router, enter your passphrase and confirm. Closing the device link
clears the search and results. The result and the list show the saved
deadline when you request an inbox or confirm a renewal. Retrying preserves
its original deadline. If the deadline is missing, reopen the link or
check the new inbox.

#### Use the inbox from a saved conversation

On a linked desktop or a phone in **Phone only** mode, open **Update
devices or read a conversation**. Select a chat, enter the device
passphrase and choose **Read saved copy**. Below the texts, the app
shows the local inbox status for that contact.

Once the device has saved more than 50 texts, choose **Older saved
texts** or **Newer saved texts** with the device passphrase to move
between local pages. You can browse these pages offline even if the
original desktop has never shared full history. **Continue catch-up**
is available only for a conversation with a full-history transfer.

After a single inbox check, reply or history sync, **Browse saved pages**
appears when another page is available. It keeps the page you just saw.
Enter the device passphrase and choose **Older saved texts** or **Newer
saved texts**. Browsing does not check the router or retry a reply.

- **Set up this inbox** prepares a request through shared history when
  available. Otherwise it prepares a private code. The original desktop
  and contact must each approve before delivery starts.
- **Check this inbox** prepares a check for this contact alone.
- **Wait for texts** fills in this chat’s saved router and selects a
  longer **Receive only** check. Review the address and confirm with
  your device passphrase. The saved page stays visible while you wait.
  The original desktop can stay off.
- After setup, **Reply from this device** keeps the saved page visible
  above a new draft. **Use matching history router** keeps that page and
  draft together and clears earlier consent. Changing contacts clears
  the draft. An older page may omit recent replies. Check the inbox
  first if you need the latest texts.
- **Renew this inbox** starts a separate request for continued access.
- **Check for receipt · Receive only** checks a submitted reply without
  retrying it. If the saved page and directory disagree, reopen the
  queue to review the current status.
- **Review pending reply** prepares a check that can retry the saved packet.
- **Receive only** collects texts and acknowledges them while leaving
  queued replies on this device. Confirm the contact and router first.
- **View queued replies** lets you review the local queue before retrying.
  During renewal, use **Check for confirmation**. Read the saved copy
  again to refresh an expired status.

These buttons select the displayed contact without contacting a router.
Switching to the inbox clears the previous draft, passphrase and
consent. A shortcut can fill in the selected chat’s saved router.
Changing contacts clears the displayed texts. Verify the
selected contact, enter or select the pinned router and confirm the
action with this device’s passphrase. The saved status cannot tell
whether the contact is online or a revocation is on its way.

#### Remember a router for selected inboxes

For a single chat, you can save the pinned router while sending your
first reply. Check the contact and address, select **Save this router**
and send. The device saves the address only after the contact confirms
delivery and the inbox is ready. **Send and wait** uses the same rule.
A queued reply or missing receipt leaves any previous address in place.
If delivery succeeded but the address could not be saved, use an inbox
check to save it without sending the message again.

1. On the linked device, choose **Check inbox** or **Receive only** and select one to four
   contacts using the same router. Enter and verify the address and
   public key, select **Save this router** and confirm the check. The
   device saves a separate entry for each successful inbox that has
   received its signed setup or first text. Check each result.
2. Look under **Saved inboxes** now or after reopening the link. Each group has
   up to four inboxes with the same saved address and key. Groups show
   the earliest expiry and flag pending replies. Inboxes waiting for
   renewal stay separate. Choose the review button for **Check inbox**
   to retry pending replies or **Receive only** to hold them for the
   whole group. If no replies are pending, **Wait for texts** prepares
   a longer receive-only check. These shortcuts fill in the contacts and
   router, clear the draft field and leave history sync and background
   checks off. Review every
   contact ID and the router key, enter the device passphrase and
   confirm to connect.
3. To remove the saved details, choose **Forget saved router** for
   that contact and confirm. Other contacts keep their own entries.
   Messages, pending replies and inbox access stay intact.

To check a different combination, choose **Check inbox** and select
the contacts manually. **Use saved router** appears only when every
selection has the same unexpired address and key.

If you saved the address for only some chats, look for **Receive only
in 2 chats** under **Saved inboxes**. During private sign-in, successful
inbox checks can group newly established chats by their verified router
key. After a restart, a new inbox can join a restored group if the
address and key you checked match the group’s saved router. A history
address must also match the current inbox grant.

Even without a saved address, the vault can match a waiting inbox to
an active chat by router key when you reopen the link privately. Check
the waiting inbox once, then review the group and enter the address
for the group check. The app keeps the match only while both grants
remain valid and the link stays open. If the group doesn’t appear,
check one earlier inbox on that router or reopen the link.
Reopening the link rebuilds groups from the vault. A group of
two to four active inboxes can share one check when the router keys
match and the saved addresses agree. Review the IDs. If one of the
selected inboxes has a saved address, compare its address and key
and choose **Use matching inbox router** when offered. Otherwise,
enter the address once. Changing the selection clears the borrowed
address. Enter the device passphrase and confirm. The app leaves
replies queued and saves the address for the other chats only if you
select **Save this router**.

For more than four established inboxes with the same verified router
key, start with **Receive only**. If just one to three chats need an
address, the app includes enough chats with matching saved addresses
to start a group of four. Check all four IDs and choose or enter the address.
The running count includes each completed inbox once across retries.
After four successful checks, **Review
next 4 inboxes · Receive only** selects up to four more contacts. Each
group requires its own review and confirmation. The app skips chats
already checked in this sequence and keeps replies queued. It fills an
address only if all the newly selected inboxes have that address saved.
If saved addresses disagree, review those inboxes separately.

In source builds after `d5d1a9a622b7`, the sign-in picker can also
start a sequence with one, two or three inboxes. For example, checking
two out of five offers **Review next 3 inboxes · Receive only**.
The count covers the compatible inboxes shown together in that picker.
Finish interrupted checks first. A new review always requires fresh
consent and the linked passphrase.

**Review last inbox · Receive only** leaves a single remaining chat in
summary view by default. You can also select **Receive only in 1 chat**
under **Saved inboxes** for the last chat of a group without addresses.
Check the full contact ID before confirming.

When you start with **Review inboxes for new texts** and have several
router groups, expand **Unchecked since sign-in** after a receive-only
check. It lists ready inboxes that still need a check, including
interrupted ones. Pick a group by its full IDs. Check its router and
confirm again. Drafts stay queued. The list resets on the next sign-in.

If at least one chat has only a saved history router, look under
**Shared history**. As soon as a history sync saves that address,
**Receive only** can check up to four matching active inboxes together.
Chats with a saved inbox router can join when the address and key
match the history router. Check chats with a different saved address
separately under **Saved inboxes**.

Review the selected IDs and the router address, then tap **Use matching
history router**, enter your passphrase and confirm. The original
desktop can stay off. This leaves replies queued and shows a summary.
After the check, you can choose **Receive only** again if the vault
still confirms the match. Review the selection and confirm each time.
With an older daemon, reopen the link to refresh the shortcut.
You can separately choose to save the address for future inbox checks.
Use **Review chat** to sync history when the original desktop is back
online.

The address and key stay in the encrypted vault on this device. The
shortcut ends when access expires, is renewed or is revoked locally.
It is available in the private Linux launcher and the Android app in
**Phone only** mode. The current network settings must allow that router.

#### Review inbox approvals on the original desktop

Open **Account and Vault → Approve a device or revoke a link**. Choose
**Manage device…** beside your phone or tablet, compare its full ID and
select **Review inbox approvals**. Enter the original vault passphrase
and confirm the local review. No router connection is needed.

Each verified chat shows the latest unexpired deadline you approved for
that device across all routers. Check the full contact IDs if names
match. If you approved linked reply sharing, its deadline appears
separately. It may end before ordinary inbox access.

For an active device, **Set up more chats** lists verified chats with
no current approval recorded here. If more than four remain, search by
name or ID. Choose up to four and select **Review**. Compare the device
and contact IDs and confirm again with your vault passphrase before
showing the QR code. This local review sends nothing. Each chat still
needs its own inbox request, approval and acceptance.

To compare your phone and tablet at once, open the verified chat on
the original desktop and choose **Security → Linked devices · Preview
→ My devices**. Check the preselected contact’s full ID, enter your
vault passphrase and confirm. You can also choose **Review my devices
for this chat** from **Linked inbox · Preview** and select the contact.

Compare each device’s full ID, history permission, inbox deadline
and reply sharing deadline. **Sync requested** means the desktop
received a request for the current history permission. The device
may still be waiting for its messages. An inbox can expire while
history stays shared, and a device can receive new texts without
access to older ones.

**Set up history sharing** and **Review stopping history sync** open
a separate form for the selected device and chat. Check both IDs
again and confirm with your passphrase to make a change. These actions
leave inbox approvals alone.

For a new inbox or renewal code from your linked device, choose
**Use private inbox request** on its row. Check the selected chat and
full device ID. Enter the pinned router, match the requested duration
and paste the code before entering your passphrase and confirming.
Changing the code clears your passphrase and consent. Changing the
contact also clears the device, router and code.

A paused device may still receive texts under an earlier approval.
A missing deadline means this desktop has no unexpired record for that
device and chat. Older versions may lack records for 15-minute approvals.
Neither review extends access or confirms whether the contact accepted
an approval or stopped delivery.

**Earlier device list** marks a sharing approval issued before the
latest device list recorded here. When approvals overlap, the review
shows separate deadlines for the earlier and current lists. Neither
deadline confirms which approval the contact accepted. If an active
device has only an earlier sharing approval for a chat, choose **Prepare
device list update** in either review. The [update form](#resume-replies-after-a-device-list-change)
selects that device and leaves out contacts and messages. It creates no
copy until you supply the new request and confirm.

For a lost device, [revoke the link](#revoke-a-device-link).
Use [Review shared chats](#review-history-access-on-the-original-desktop)
to check history access separately.

#### Review delivery devices

On the **sender’s Linux desktop**, open the verified chat and choose
**Security → Linked devices · Preview → Their delivery devices**.
The chat is already selected. You can also open **Account and Vault → Approve a
device or revoke a link → Linked inbox · Preview → Review delivery devices**.
Select the conversation if needed, check the contact ID and confirm with
your desktop passphrase. This reads the local vault without connecting
to a router, retrying delivery or changing access.

Each row shows a linked device you accepted for this contact, its full
ID, when access ends and how many texts are pending for that device.
**Prepared** copies are sealed for delivery. A copy stays in this count
until its receipt arrives, so the device may already have it.
**Waiting** copies have yet to be prepared or sent. If the counts
stay the same, ask the recipient to unlock that device and check the
inbox while both clients can reach the approved router.

Each device keeps its own delivery queue. If one approved router
disconnects, the sender can keep delivering through other approved
routers even when the disconnected queue fills a batch. Pending
copies stay on their original route and can resume when it reconnects
while access is still valid. Reconnecting does not extend access.

With updated clients, a new or renewed day approval lets a contact
prepare up to four ordinary texts per chat for Android or two for
a linked Linux desktop. The next group waits for all outstanding
receipts. Short previews allow one outstanding text
per device. Existing approvals keep their original limits.
Older clients may reject a request for four texts.
For **Linked reply sharing allowed**, the totals include queued reply
copies. The regular conversation has separate receipts. Setup signals
and renewal confirmations do not count as texts.

If two or more inboxes allow reply sharing, compare their numbered rows.
With three or more, expand **Compare reply sharing**. Check the full
device IDs each time because the numbers only apply to this review.

- **Approvals match until** shows the earlier of the two deadlines.
  The accepted inboxes use the same router and signed device list.
  A device may still be offline or have learned of a revocation.
- **Different device lists** means the account owner should
  [update the device lists and renew affected inboxes](#resume-replies-after-a-device-list-change).
- **Different routers** requires fresh setup to change routers. Renewal
  keeps the existing router. Let the affected inbox expire and set it up
  on the other device’s verified router. If the device lists also differ,
  update both lists before setup and renew any remaining stale approval.
- If only one inbox allows sharing, the account owner can request it
  on another device during setup or renewal. The contact must approve it.

This is a snapshot across all routers. It cannot tell you which devices
are online or which have already read a text. Review again to refresh it.
A revocation takes effect here when this desktop receives it. Access
also ends at the deadline. For your own devices, use the account’s
device list and [review history access](#review-history-access-on-the-original-desktop).

##### Stop one linked inbox

If you no longer want to exchange texts with one of your contact’s
linked devices, choose **Review stop** beside that device. Check the
full device ID, contact, deadline and queued count. To leave delivery
unchanged, choose **Cancel**. To end the inbox, enter your desktop
passphrase again, confirm the selection and choose **Stop delivery
to this device**. If the queue or grant changed, review the current
list before trying again.

This ends both directions of that inbox on your desktop. It discards
queued copies for this device, including retries. Texts already sent
may still arrive, and saved copies remain readable. The regular DM,
other linked inboxes and the contact’s device enrollment stay intact.
The owner can still share history with that device.

To tell the linked device, copy the encrypted stop notice before
closing the result and share it privately with your contact. Nothing
is sent automatically. If no code appears, the local stop still holds.
Without the code, the linked device can keep showing the old deadline
and trying to send until then.

On the **affected linked device**, open **Linked inbox · Preview**,
select the sender and choose **Apply stop notice**. Paste the code,
enter this device’s passphrase and confirm. No router is needed. If
there are unsent drafts, save anything you need and remove those drafts
in **View queued replies**. Resolve any pending renewal before applying
the code. A notice for a previous approval cannot close a renewed inbox.

After verification, retries stop. A reply still awaiting a receipt
has unknown delivery status. Saved chats show when you can request a
fresh inbox. Wait until the original deadline and repeat both approvals.

#### Review a request on either desktop

On your **original desktop**, wait for the linked device to import the
encrypted copy and request inboxes over the shared route. Choose
**Review inbox requests for this device** below the copy. This clears
the copy and fills in the same device ID and router for review.

If you closed the copy, open **Account and Vault → Approve a device or
revoke a link**. Choose **Manage device… → Review inbox requests** beside
your linked device and enter the pinned router. You can also start from
**Linked inbox · Preview → Review requests by device** and select the
device under **Choose an approved device**.

Compare the full device ID and router key with the linked screen. Confirm
the review with your desktop passphrase. The desktop lists recent requests and
renewals for that device across shared chats on that router, earliest
deadline first. Previously forwarded requests can appear until they
expire. Only approve requests you recognize.

If a request to share linked replies uses an **earlier device list**,
the original desktop or Android phone offers **Prepare device list update** in place of
approval. This can happen when you link another device before finishing
setup. Compare the full ID, then [update the requesting device](#resume-replies-after-a-device-list-change).
For a private code, use the same option under **Manage device…**.

- For a new inbox, choose **Renew this inbox** on the updated device.
  If the old request expired, start setup again. Retrying an old code
  cannot change the device list it used.
- For a pending renewal, check whether the contact already accepted.
  If so, [finish the renewal](#renew-a-linked-inbox) before requesting
  a fresh approval. Otherwise wait for the 15-minute setup window to
  close before discarding an unaccepted renewal.

Ordinary requests without linked reply sharing can still be approved
separately. Updating the list never accepts a request.

On **either desktop**, open the verified chat and choose **Security →
Linked devices · Preview → Inbox requests**. Check the selected contact
ID and [choose or enter the pinned router](#choose-a-connected-router-for-device-setup).
You can also select the contact in
**Account and Vault → Approve a device or revoke a link → Linked inbox
· Preview → Review received requests**. Under **Review other contacts
too**, you can select up to three more contacts on that router. Confirm
with the desktop passphrase to see received requests and available
retries for those chats. This local check does not send or approve anything.

If a contact missed setup or renewal confirmation, look for **No receipt
yet** after the first minute. The contact may have received the signal
even if its receipt was lost. Compare the full device ID with the contact
and choose **Review retry**. This fills in the ID and selects the matching
retry. Check the router and access deadline, enter your passphrase again
and confirm. A receipt, another retry or a replacement grant can make
your selection stale. Open **Review received requests** again if it changes.

Compare the full device ID with the one on the linked device. Choose
**Review this device** to fill the ID and select the matching action.
Check the contact, router and duration again. The form defaults to 15
minutes, even for a longer request. Choose the requested duration and
confirm with fresh consent and the desktop passphrase. If a newer
request replaces your selection, review it again before confirming.

For a group, match the full contact ID as well as the device ID. After
you handle one request, save its fallback code privately if needed.
**Review remaining requests** clears that code and returns to the other
requests from this review. Confirm each separately with fresh consent
and your passphrase. Run a new review for requests received since then.

The owner can resend an approval until the setup deadline. Seeing a
request on the owner’s desktop does not tell you whether the contact
has accepted it. The contact’s desktop removes the approval request
after acceptance. A missed delivery can then appear as a separate retry.

#### Choose a connected router for device setup

On the original Linux desktop or the contact’s desktop, open **Choose
a saved, connected router** above the empty router field. Compare the
full address and public key with the other devices, then choose **Use**
beside the matching address. Choose the duration and paste any private
request code after selecting the router. Enter the vault passphrase
and confirm separately. Selecting a router sends nothing.

The list shows saved connections that still match the key in Mesh.
It excludes temporary recommendations, blocked keys and disconnected
routers. The desktop checks the connection and saved key again when
you confirm. If either changed, clear the field and verify the router
again. You can also type the full address and key. For a loopback
address, all profiles need access to that router on their own machine
or through the test tunnel. Private LAN addresses require the Linux
development build with `experimental-remote`.

On the linked device, use the separate [saved inbox router](#remember-a-router-for-selected-inboxes)
or [shared history router](#remember-a-shared-history-router) for the selected chats.

#### Set up the linked inbox in the Linux app

Launch each profile through the regular Linux desktop launcher. A manually
paired browser cannot use the inbox. Public v0.1.8 linked inboxes require
a router pinned to `127.0.0.1`. Try this on one test machine with different
profile directories and the same pinned router for all three profiles.
Ordinary desktop DMs still support approved remote routers.

```sh
wobbegong --data-dir /path/to/profile --no-relay-discovery --relay '127.0.0.1:port#key'
```

Replace the profile path and router specification with your test values.
Alice and Bob must first verify each other’s safety codes. Alice should
[link the second profile](#link-a-second-device-in-the-app-preview).
For each inbox action, [choose or enter the router](#choose-a-connected-router-for-device-setup), check the IDs and
confirm with that profile’s passphrase. If Alice already
[shares this chat’s history](#set-up-shared-history-in-the-app) with the
linked device, she can use the same router for inbox setup. Keep all
three profiles unlocked and connected. Check the full device ID and
router key independently. Choose the same duration on each profile and
finish within 15 minutes of the request.

1. On the linked device, choose **Send new inbox request** for Bob.
   Under **Request other inboxes too**, you can select up to three more
   shared chats on the same router. If each selected chat has the same
   saved history address and key, choose **Use saved router**. Starting
   setup from a saved chat or group fills in that router for review.
   If only some chats have an address saved, the field stays blank.
   For chats from the same desktop and router, choose **Use matching
   history router** after checking the address and key. Conflicting
   addresses hide this option. Selecting the router clears any previous
   consent without fetching history or saving a new inbox address.
   Check each full account ID and choose
   one duration for the group. Each chat needs a new inbox. If any chat
   already has an inbox or the router key differs, reopen the link and
   check the selection. The app creates all the requests together, then
   reports delivery separately. This step fetches no messages.
2. On the original desktop, [review requests by device](#review-a-request-on-either-desktop).
   On an [original Android phone](../wobbegong-android/README.md#share-chats-from-android),
   [review inbox requests by device](../wobbegong-android/README.md#review-inbox-requests-by-device-on-android)
   in **Router only** mode. You can also use **Inspector → Security →
   Inbox requests** in Bob’s verified chat.
   Find Bob’s full contact ID and choose **Review this device**. Confirm
   **Approve and send new inbox** only for the device Alice just requested.
3. On Bob’s desktop, review received requests for Alice and verify
   the same device ID. Confirm **Accept received inbox**. Delivery starts only when Bob accepts.
   Continue with step 4 below.

Repeat steps 2 and 3 for each selected conversation. Each contact can
accept independently. Choose **Review inboxes after approval** on the
linked device to select the same chats and router for **Check inbox**.
Uncheck any contacts still waiting for approval and confirm with your
device passphrase. Checking an inbox can send queued replies.

For one missing request, choose **Review retry or private code** beside
that contact. After reopening, use **Review request retry** in
[Find a saved conversation](#find-a-saved-conversation). You can select
up to three other matching requests before you confirm. Check the IDs,
duration and router again. Private codes are available one chat at a time.

A successful send leaves delivery unconfirmed. If either message is
missing, retry or transfer the displayed fallback code privately to the
next person. The shared route carries no history during setup. Without
a shared route, transfer the request privately. The original can still
send the encrypted approval over a saved, connected router.

1. On **Alice’s linked device**, open the confirmed link and choose
   **Linked inbox · Preview → Request a linked inbox**. Enter Bob’s full
   account ID and router. On a linked Android phone, you can
   [scan the router or select the Lab pin](../wobbegong-android/README.md#scan-the-shared-router)
   before confirming. Choose the duration and give the request code
   and duration to Alice’s original device. If Alice started on Android,
   open **Show 4 QR codes for inbox request**. On her original phone,
   [select the contact, device, router and duration](../wobbegong-android/README.md#approve-a-linked-inbox-from-an-android-phone)
   and tap **Scan inbox request**. Choose **Play parts automatically**
   on the linked device. Review and approve on the phone, then continue
   at step 3. The same request code is available for private transfer
   if either device lacks the QR option.
2. On **Alice’s original desktop**, open Bob’s verified chat. Choose
   **Security → Linked devices · Preview → My devices** and confirm the
   local review. Compare the full ID with the linked screen, then choose
   **Use private inbox request** on that device. Alternatively, choose
   **Approve and send to contact** in **Linked inbox · Preview** and
   select Bob and the approved device manually. Choose the saved,
   connected router, match the duration and reply sharing choice,
   paste the request and confirm. Bob must be connected and unlocked.
   If delivery fails, give Bob the displayed approval privately.
3. On **Bob’s desktop**, choose **Review received requests** in the
   same panel. Select Alice and the router, then confirm the review.
   Check Alice’s full device ID independently and choose **Review this
   device**. Match the duration and reply sharing choice and confirm
   **Accept received inbox**. For a private approval code, use **Accept
   a contact’s inbox** instead and paste the code. Bob can also
   [accept on Android](../wobbegong-android/README.md#accept-a-contacts-linked-device-on-android).
   Leave Bob’s client open, unlocked and connected. For up to one minute
   after acceptance it sends an encrypted setup signal over the approved
   router. This lets the linked device send first without putting a
   placeholder in anyone’s chat.
4. On **Alice’s linked device**, choose **Review inbox after approval**
   on the request result to fill in Bob’s ID and the router. This clears
   the private code. If you already closed the result, select **Check
   inbox** and enter the same details. Confirm the check right away. Keep
   the app open during the seven-second check. Once it says you can
   reply, choose **Reply in this chat** or **Write a message** for an
   empty chat. The checked texts stay above the composer while you type.
   Check the full contact ID and router, enter your device passphrase
   and confirm **Send from this device**. By default the send finishes
   as soon as the linked vault verifies Bob’s receipt. To stay in this
   chat, select **Wait for new texts after delivery** before entering
   the passphrase and confirm **Send and wait**. Keep the app open for
   up to 30 seconds total. After delivery the app only receives and
   acknowledges texts. It can reconnect to the same router without
   sending the reply again. If the wait ends disconnected after delivery,
   **Recheck 1 inbox · Receive only** checks for an answer without
   resending the original reply. If no receipt arrives, the normal
   seven-second send limit still applies. This choice resets after
   each send and is unavailable when queuing a draft.
   On the [Android lab build](../wobbegong-android/README.md#check-linked-inboxes-while-the-app-is-closed),
   **After confirmed delivery** lets you request background checks for
   this chat with the same send. If Bob’s device confirms delivery,
   Android asks whether to close the app and check this inbox. You can
   decline without affecting the delivered reply. A queued reply
   leaves background checks off.
   **Check inbox** still listens
   for the full seven seconds, even after a retry succeeds. Changing the
   contact clears the draft and conversation. If the first minute has
   passed and the app still says **Waiting for setup**, ask Bob to
   [retry setup](#retry-missed-inbox-setup). The result shows when access ends.
5. Reopen Alice’s original profile and unlock it on the same router.
   Check for one copy of each text. Only the original can confirm regular
   delivery to Bob.

##### Retry missed inbox setup

After Bob has accepted the inbox, Alice’s original desktop can stay off.
When the acceptance result shows an active delivery window, ask Alice
to choose **Receive only** for setup or **Check for confirmation** for
a routed renewal before the displayed time. Keep Bob’s app unlocked
and connected. The notice changes when the window ends. This does
not prove receipt or resend anything.

If Alice’s phone is still waiting, Bob can select
**Check for missed setup** on the acceptance result. For a renewal
sent over the router, choose **Check for missed confirmation**.
Continuing clears any private confirmation code on screen. Compare
the full device ID and router key and confirm the check with Bob’s
passphrase. The review checks just that device and signal on the original
router. If the window is still open, Bob sees its end time. If a retry
is available, **Review retry**
opens a separate confirmation before anything is resent. Ask Alice
to check again within the next minute. The same shortcuts appear after
a retry while its result is open.

If the result is closed, on **Bob’s desktop** open the verified chat and choose **Inspector →
Security → Their delivery devices**. Confirm the local review. If the
first minute has passed without a receipt, ask Alice which device is
still waiting. Choose **Review setup retry** beside that device. For a
missed routed renewal, choose **Review confirmation retry**. Compare
the device ID and original router key, then confirm with Bob’s passphrase.
A newer attempt or receipt invalidates the selection.

Alternatively, [review received requests](#review-a-request-on-either-desktop)
for Alice and choose **Review retry**, or select **Retry inbox setup**
and enter the ID manually. Verify her full linked device ID and the original
pinned router, then confirm with Bob’s passphrase. Keep Bob’s desktop unlocked
and connected. On **Alice’s linked device**, choose **Check inbox** before
the displayed retry deadline.

The retry lasts up to one minute and keeps the original access deadline.
It sends only the encrypted setup signal. The app rejects retries after
setup is acknowledged or a text is queued for that grant. If Bob has already
sent a text, check the inbox for it. On older builds that discarded the
signal, a new plain text from Bob’s regular chat can finish setup.

##### Queue a reply

On a linked Android phone, Back or collapsing **Linked inbox** while
writing asks whether to leave the reply. **Keep writing** returns to
the draft. **Queue for next check…** selects the local queue option
when the inbox allows it. Both choices clear the passphrase and consent.
Only **Queue reply** saves the draft. Discarding an edit leaves the
existing queue unchanged. Switching apps can clear unsaved text.

Choosing a different contact, opening a saved chat or changing inbox
actions also asks before dropping a linked Android reply. **Keep writing**
retains the original contact and draft. If you discard the draft, the app
checks the selection again before switching. A stale shortcut leaves the
draft in place. No switch sends a message or retries a queued reply.

To write while disconnected, select **Queue for next check** below
your text. In the latest source, you can leave the router address blank
for local drafts. Verify the contact and access deadline, re-enter the device
passphrase, confirm and choose **Queue reply**. This saves the text in
the encrypted vault without contacting the router. It requires an established
inbox with time remaining. You can edit or remove the first reply until
a check connects and prepares it for delivery.
When connected, confirm **Check inbox** before the deadline. Checking
a group that includes this contact also attempts delivery.

When you choose **Send from this device**, the linked vault saves
the encrypted packet before connecting. If the router is unreachable,
**Saved on this device** means the reply is queued. Choose **Review
retry** to fill in **Check inbox** with the same contact and router.
Check both, enter your passphrase and confirm before access ends.

In development builds, a single pending inbox also offers **Queue another
reply**. Enter the next text, review the contact and confirm with your
passphrase. This saves it in the linked vault without connecting. Up to
eight replies can wait per contact, including the one awaiting a receipt.
**Check inbox** sends them in order as each receipt arrives. Check again
if replies are still pending after seven seconds. Unsent replies are
discarded when access expires. Only the reply awaiting a receipt may
already have reached the contact.

During the last five minutes of inbox access, expand the reminder on
the open link to see the earliest deadlines first. Compare the full
contact ID and choose **Review renewal** or **Review renewal confirmation**.
If only a receipt is outstanding, **Check for receipt · Receive only**
checks one inbox without retrying the reply. Each exchange requires
fresh confirmation. Closing the link clears the reminders.

You can review up to four expiring inboxes together when the vault
matches their router keys and saved addresses are compatible. Choose
**via desktop** for shared chats on the same original desktop or
**by code** for a private handoff. Compare every ID before choosing
the router and duration. Each contact still approves separately.

After requesting renewals together, expand the reminder again to
review their confirmations as a group. The group excludes chats with a
pending reply or conflicting saved addresses. If the old inbox expires
first, look under **Finish inbox setup** for the remaining confirmations
and their **Finish by** time. Recheck the IDs and enter the router again
if its saved address expired. Confirming access sends no queued replies.

With the private link open, **Review expiring drafts** appears during
the last five minutes of access. Check the contact ID, local time and
number of unsent drafts. A reply awaiting a receipt is counted separately.
Use **Check for receipt · Receive only** on that warning to check the
earlier reply while leaving the drafts queued. If renewal is pending, **Review
renewal confirmation** prepares the confirmation check instead. Finish
renewal before the original deadline to keep the drafts. Opening a
review sends nothing. The warning appears only in the app.

If the linked app closes before delivery is confirmed, reopen the link.
**Reply pending** on the linked inbox means the device has a queued
text or is waiting for a receipt. Under **Pending replies**, check the
full contact ID, the number of unsent drafts and the access deadline.
Only the first reply can be awaiting a receipt. Its text stays hidden.
If the first reply is awaiting a receipt, try **Review receipt check**
before retrying. To send drafts, choose **Select to send**. To retry
the first reply and send the remaining drafts, choose **Select for retry**.
Both send options prepare
**Check inbox** without sending anything. Enter the same
pinned router and device passphrase, review the selection and confirm.
The app sends the queue in order and reuses any packet awaiting a receipt.
Opening the link or selecting a contact
alone sends nothing.

To get new texts while keeping drafts on this device, choose **Receive
only** in **Linked inbox · Preview** or under **Pending replies**.
Confirm the pinned router and device passphrase.
The app normally listens for seven seconds and acknowledges incoming texts.
It never sends or retries queued replies. A receipt for an
earlier send can still arrive. The next draft stays editable, and
the original expiry time still applies. Use **Check inbox** when
you want to send the remaining replies.

If you’re expecting a text, select **Wait up to 30 seconds for new
texts this time** before entering your passphrase. Keep the app open.
The original desktop can stay off. Each selected inbox listens for up
to 30 seconds, in parallel. After receiving a new text or a copy of a
reply from another linked device, it finishes after four quiet seconds
or at the time limit. It keeps at least the usual seven-second window
while access remains valid. Setup and receipts alone do not end the wait.
If a connection attempt times out or is interrupted, the app tries the
same address and router key again after four seconds. This does not
extend the wait or grant. A different key stops the check. If you see
**Connection lost**, check again for missed texts.
Changing contacts or routers clears the choice. The longer wait and
background scheduling are separate choices. Selecting one clears the other.

After sending a reply or checking one ready inbox, choose **Wait for
texts** on the result to listen for the next reply. The form uses the
contact and router you just checked, even if you saved a different
router earlier. Verify both and enter your device passphrase again.
The conversation stays visible while you wait. Changing chats or
routers clears it. When the check ends, the new result replaces it.
The shortcut leaves other inboxes, background checks and history sync
off. It disappears if a reply is pending or access needs renewal.

To read the queue first, choose **View queued replies** instead. Confirm
with your device passphrase. With the address blank, you can review,
edit, remove or add unsent drafts until access expires. If this inbox
has a saved router, **Review send with saved router** or **Review retry
with saved router** opens a separate confirmation for the replies you
just read. Check the address and key. If the saved entry changes,
review the queue again.

Check **Unread updates** before replying or sending a queue. The counts
separate incoming texts from replies saved from your other devices.
When checking several inboxes, match the contact ID to the chat you
want. **Read saved activity** cancels the send confirmation and selects
that chat in the reader. Unlock it to read the updates. Queued replies
stay on this device. These counts only cover activity already saved here.

While writing a new reply in an active inbox, **Read saved activity**
opens **Read beside your draft**. Verify the contact ID and enter your
device passphrase. The oldest unread update opens above the editor and
the page is marked as read locally. Your unsaved draft stays in the
editor. Sending or queueing it still requires fresh confirmation.

You can also read while editing a queued reply or writing a follow-up.
Open **View queued replies**, choose **Edit reply** or **Queue another
reply**, and start typing. Use **Read saved activity** for the oldest
unread update or **Read latest saved messages** to look back. The
original reply stays visible above the saved page. Reading works
offline and leaves the queue unchanged. Confirm separately to save
your changes before access expires.

To look back through a chat while writing, choose **Read latest saved
messages** under the draft. Check the full contact ID and unlock the
page. Page 1 holds the latest saved texts. **Older saved messages**
and **Newer saved messages** move one page at a time. Each unlock
reads one local page, updates its read status and clears send consent.
You can leave the router blank. A partial copy may lack later edits
or deletions.

Select **Check for new messages** below a new draft to check the
current inbox while the original account is offline. You can also
check while editing or adding to an entirely unsent queue. Use a
matching saved router or enter the approved router when reviewing
the queue. If a reply is awaiting a receipt, check for that receipt
before editing because it can change the order of the queue.

On linked Android, type a reply and scan the router or choose **Use
lab router**. If you then select **Queue for next check**, the send
field clears. You can still review the selected router under **Check
for new messages**. After the check, **Queue reply** saves locally.
Changing the text clears the passphrase and confirmation.

If you opened the queue without a router, start typing in the editor.
In Android Test `f6062b771c66`, you can also select **Queue for next
check** before choosing an address for a new draft.
With no matching saved address or Lab pin, expand **Check for new
messages with a one-time address**. Enter the approved loopback address,
port and public key, then select **Review receive only**. Android also
offers **Scan router QR code**. The address clears from the editor when
the confirmation opens. Saving the draft is local. A later send requires
its own address and confirmation.

Verify the contact and router key in the prompt, confirm the check, enter
your device passphrase and choose **Receive only**. This checks one
chat for about seven seconds and sends delivery receipts. It opens
the oldest unread page, including replies shared by your other
devices. A quiet check preserves the current page. The draft stays
unsaved, and the check leaves history sync and background checks off.
This also works before a new inbox has any saved messages or a contact
name. Compare the full account ID. The first incoming text opens beside
your draft. Confirm separately to send or queue what you wrote.
When editing, the check keeps the original reply visible above the
incoming text. If the queue changed, the editor keeps your text and
blocks saving over a different reply. Cancel and review the queue again.

If you saved only the history router, a queue opened offline can
offer **Review send with matching history router** or **Review retry
with matching history router**. Receipt checks and renewal can also
use that address when the vault confirms the same inbox key and
deadline. Check the displayed contact and key before confirming.
The app leaves history sync off. A saved inbox address takes priority.
If neither address is available, enter the approved router before
reviewing the queue. Review alone never connects. You can
edit unsent drafts even while a device list change pauses sending.
After queuing a draft or follow-up, choose **View queued replies**
beside the result to keep the same contact and router. Enter the device
passphrase again to read the queue locally. You can also choose
**Receive only** without reopening the link. The app offers
the address again only if the vault still matches it to this inbox.
Sending requires a separate confirmation. A reply marked
**Awaiting receipt** may already have reached the contact. You cannot
edit it or remove it as a draft.

Before retrying a reply marked **Awaiting receipt**, choose **Check for
receipt · Receive only** in the queue. Check the contact and router
key, enter the approved address if blank and confirm with your device
passphrase. This checks for receipts and incoming texts without
resending or releasing later drafts. The chat stays closed by default.
If drafts remain, choose **View queued replies** to review them.

If the receipt is still missing, sync shared history with your original
desktop, then open **View queued replies** again. When the exact reply
is in the saved history, **Saved on desktop · Awaiting receipt** offers
**Stop retry…**. Review the text, enter the device passphrase and confirm
**Stop retry** to stop sending this packet. This keeps the saved copy
and leaves later drafts unsent. It cannot recall a message or confirm
delivery. Choose **Keep retry** to leave the queue unchanged.

For each **Unsent** reply, including the first, you can choose either action.

- **Edit reply** shows the original text above the editor. Make your
  changes, enter the device passphrase, confirm and choose **Save
  edited reply**. The text keeps its place in the queue. **Cancel edit**
  leaves the original intact.
- **Review removal** shows the text you selected. Choose **Keep reply**
  or enter the passphrase and confirm **Remove unsent reply**.

Both actions are local. To send the replies you just reviewed, choose
**Review send** or **Review retry**. Check the contact, router and
messages shown in order. Enter the device passphrase again and confirm
**Send reviewed replies** or **Retry reviewed replies**. If the queue
changed, open **View queued replies** again. **Keep queued** cancels
the send without changing any replies. To add a follow-up, open
**View queued replies** again and choose **Queue another reply**.
The earlier replies stay visible while you write. On Android, you can
also [add shared text](../wobbegong-android/README.md#share-text-to-a-dm)
to the empty follow-up. Confirm with your device passphrase to save it
locally, or choose **Cancel follow-up** to keep the queue unchanged.
Review the new list before sending. If the queue changes during review,
open it again before adding a follow-up.

**Check inbox to send pending replies** opens the general **Check inbox**
action. It sends whatever is pending at the time of the check.
On a linked phone or desktop, the form lists the selected chats with
pending replies. It shows local counts and warns about missing receipts.
If those reminders change before submission, review the selection again.
To approve specific text, choose **View queued replies** for one chat
and review its send or retry separately. **Switch to Receive only** keeps
the selected chats, resets the form to a summary and clears prior consent.
Confirm the router and enter your passphrase again to connect.

If the connection drops, check how many replies were confirmed. Even
the first reply may have arrived before its receipt was lost. Leave it
in the queue instead of typing it again. **Recheck 1 inbox · Receive only**
can collect late receipts without sending drafts. **View queued replies**
shows what remains so you can review it before retrying.

When access ends, the app clears the open queue,
including any removal preview and unsaved edits. For a reply that was
awaiting a receipt, reopen the link to check for **Delivery unknown**.

Before switching to an older build, send or remove all unsent replies.
Older builds cannot open an inbox session with an unsent first reply.
Previously sealed replies remain locked.

If access expires, unsent replies disappear without a delivery warning.
**Delivery unknown** means a packet was prepared and no receipt was saved.
The contact may have received it. The warning also appears on the
saved page and beside the reply field for that contact. For a chat
with shared history, choose **Review shared history** in the warning
list or **Sync this conversation** on the saved page. Confirm the router,
passphrase and sync when the original desktop is online. Reviewing
the selection sends nothing. Syncing history cannot
retry an expired reply. If the reply is still missing, ask the contact
before sending it again.

If several affected chats share a saved history router, choose **Review
shared history for 2 chats** (up to four per group). Check the selected
contacts and router. You can deselect extra chats before confirming.
Chats with no warning stay out of the selection. A history sync leaves
queued replies on this device.

The warning shows how many replies remain unconfirmed for each contact
on this device and the latest of their deadlines. A successful new send
leaves earlier warnings visible. The vault discards the retry packet at
expiry and keeps only a receipt identifier and deadline for each warning.
Matching signed history clears each warning separately. Removing the local
chat clears its warnings. An upgrade cannot recover warnings already
replaced by older builds, so a missing warning alone does not prove delivery.

The [GrapheneOS emulator test](../wobbegong-android/README.md#previous-test-build-results)
started a chat from the phone while Alice’s original app was closed.
It also recovered a pending reply after a forced app stop. After retry
and a second restart, the phone showed one copy and no reminder. The
phone used ADB reverse to reach the test router.

#### Restore a contact’s desktop

If Bob restores his desktop from backup, keep using the regular chat
with Alice. Check the safety codes again before accepting a new inbox.
Bob’s desktop checks a separate local permission file,
`device-inboxes.local`, before using an accepted device session. Leave
that file on its original installation. A normal restart keeps access.

If the permission is missing or no longer matches, Bob’s desktop stops
using the saved sessions for other people’s devices. It drops queued
copies for those devices while preserving the regular outbox. This also
applies to grants from older previews without the permission file.
An empty inbox check on Alice’s phone cannot tell her why delivery stopped.

For immediate access, Alice can revoke the old link, link a fresh
profile and [set up a new inbox](#set-up-the-linked-inbox-in-the-linux-app)
with Bob. To keep the same device, wait for the old grant to expire
and then repeat setup with a new request. Never reuse an old approval
code. This check cannot detect every rollback. Restoring a full system
snapshot or overwriting the same database while the permission still
matches can revive stale state. Reapply known revocations. The Linux
preview can [keep permissions on a separate filesystem](#keep-permissions-on-a-separate-linux-filesystem).

#### Check several linked inboxes together

Each contact needs a separate inbox approval for this device. Use the
same pinned router for the inboxes you want to check together.

Choose **Receive only** in place of **Check inbox** below to hold
replies in all selected chats. You can still use a saved router
and choose to catch up on shared history.

1. Reopen the confirmed link. In **Linked inbox · Preview → Check inbox**,
   choose a **Saved contact** or enter the full account ID. The picker
   includes local copies and recent inbox requests, even before the
   first text arrives. A saved name alone grants no access.
2. Enter the router. Under **Check other inboxes too**, choose up to
   three more contacts. Check every full account ID. Each selected
   inbox retries its own pending reply. To also retrieve shared history,
   choose **Also catch up on the selected chats**.
   Under **After this check**, leave **Show the summary only** selected
   or choose **Read oldest activity in** beside one contact’s full ID.
3. Enter the device passphrase and confirm. The app checks the inboxes
   together for seven seconds by default. A wrong router key or expired inbox
   stops the group before it connects. Try the inboxes separately if
   needed. Reopen the link to refresh the list.
4. The summary shows each contact’s result without message bodies.
   If you opted to [read new texts or linked replies](#find-a-saved-conversation), a
   single chat’s saved page can appear below it.
   When several new texts arrive in one inbox, it shows how many.
   Choose **Write a message** on a ready inbox to start a blank draft
   for that contact alone. Check the ID and router, enter the device
   passphrase and confirm the send. To see the conversation first,
   choose **Read saved copy** and re-enter the passphrase. **Select this
   inbox** prepares another check for just that contact.
5. If a check fails, setup is unfinished or the connection drops before
   a wait finishes, choose **Recheck 2 inboxes · Receive only** (the
   number varies). The count of completed checks excludes interrupted
   waits, even when texts arrived before the disconnect. Review the
   affected contacts and router, remove any chat you want to skip, enter
   the device passphrase and confirm. The recheck defaults to seven
   seconds and a summary. It leaves replies queued. Shared history
   has a separate review so you can catch up on missing pages without
   repeating an inbox check.

   During a series of receive-only checks on the same verified router,
   follow the recheck prompts until the interrupted inboxes finish. The
   next group skips the chats already checked in this sequence. Each
   recheck needs fresh consent, even if just one inbox remains. Changing
   the selected chats or closing the link ends the sequence.

#### Set up the linked inbox in a Linux terminal

Stop each client before using its profile in a command. At each of the
first three prompts, enter the same choice from the table. For step 4,
type `INBOX` to open the approved inbox.

| Access from request | Ordinary inbox | With [linked reply sharing](#share-linked-replies-while-the-original-is-off) |
| --- | --- | --- |
| 15 minutes | `INBOX` | `REPLIES` |
| 24 hours | `DAY` | `DAYREPLIES` |
| 24 hours + 15 minutes | `FULLDAY` | `FULLDAYREPLIES` |

1. On **Alice’s linked device**, run
   `wbg device chat request-inbox "$HOME/wbg-link" request-folder`.
   Enter Bob’s verified account ID. Give the encrypted request folder
   privately to Alice’s desktop. The setup and access periods start here.
2. On **Alice’s desktop**, run
   `wbg device chat approve-inbox /path/to/alice-vault request-folder approval-folder`.
   Confirm Bob’s account and the linked device. Give Bob the encrypted
   approval folder privately. Alice can now turn off her desktop.
3. On **Bob’s computer**, run
   `wbg device peer accept-inbox /path/to/bob-vault approval-folder`.
   Check Alice’s account and device IDs. Reopen Bob’s regular Linux
   client, unlock it and connect to the same pinned router.
4. On **Alice’s linked device**, run
   `wbg device chat inbox "$HOME/wbg-link"`. Wait for **Inbox ready** or
   an incoming text before sending. If the first minute passes without
   setup, have Bob send a plain text in his regular conversation with
   Alice. Wait for **Delivered** before sending another text.
   Type `/quit` to exit. Reopen the same command before expiry to retry.
5. Reopen Alice’s original desktop and unlock both regular clients on the
   same router. Check that each message appears once. Bob’s ordinary
   delivery status still depends on Alice’s original desktop. A linked
   receipt clears only that device’s copy.

The grant covers new plain texts up to 8,192 bytes. Attachments, embeds
and disappearing messages are excluded. Linked replies are limited to
2,048 bytes. A signed reply saved by Bob can return to Alice after the
grant expires. For earlier texts, edits, deletions and replies from
another device, use [history updates](#sync-desktop-texts-to-linked-devices).
For example, if your phone and tablet both reply while your desktop
is offline, each can initially see only its own reply. Reopen the
desktop and let it receive both signed copies from the contact. Refresh
the conversation on each linked device. If you start syncing before the
copies arrive, use [**Wait for changes**](#set-up-shared-history-in-the-app).
A reply already saved there appears once. If both replies have the same
timestamp, linked devices use a consistent order. The desktop can
display ties differently.

If the desktop deletes a text before the first history update, run
catch-up on the linked device. Once it receives the deletion, a late
reply receipt or inbox delivery cannot bring the text back. For a
15-minute inbox approved on an older desktop version, renew access
after upgrading so the desktop can tell which devices were eligible
for new ordinary texts. This change cannot recover deletions missed
before the upgrade.

An offline contact can miss a revocation until the notice arrives or
the grant expires. Saved messages remain. Repeat the approval steps
for a new session. To use a linked phone in place of the Linux terminal,
follow the [Android inbox setup](../wobbegong-android/README.md#check-a-linked-inbox-with-the-desktop-off).

#### Renew a linked inbox

Use this before access ends, including when a 24-hour request missed
its 15-minute setup deadline. If the old grant has expired and there
is no pending renewal, start with **Request a linked inbox**. In newer
development builds, if access ends while the app is open, choose **Find
a saved conversation → Request a new inbox**. For shared history, the
directory can group up to four eligible chats from the same desktop and
router. Each needs fresh approvals. A pending confirmation takes priority.
Reopen the saved link to refresh expired reply or request reminders.

Use the same contact, linked device and pinned router. Send codes
privately. Choose the same duration in steps 1–3 and complete them
within 15 minutes. The new expiry is measured from step 1.

In development builds, check **Linked reply sharing after approval**
before confirming. An ordinary duration stops sharing when the new
approval takes effect. If every selected inbox already allows sharing,
**Keep sharing for 24 hours** (or the duration you chose) selects its
matching **+ share linked replies** option. Check the new selection
and confirm again. If every selected chat paused after a device change,
**Request sharing again** offers the same choice after you check the new
device list. Changing the group resets either shortcut. To keep
different settings, renew the sharing and non-sharing chats separately.

1. On the **linked device**, choose **View queued replies** if any are
   pending. If you see **Device list changed**, follow the
   [steps to resume replies](#resume-replies-after-a-device-list-change).
   Otherwise, if the first says **Awaiting receipt**, try **Check for
   receipt · Receive only** before retrying. If all are unsent, choose
   **Renew and keep unsent replies**. A local review can use the saved
   router for this inbox or a matching history router. If no address is
   saved, enter the approved address when reviewing the queue. Verify
   the contact and router, select the duration and confirm. Finish step 4 before
   the **old** deadline or those replies expire. Edits and sending pause
   during renewal. Checking the old inbox can still collect incoming texts.

   If the desktop already [shares this conversation’s history](#set-up-shared-history-in-the-app)
   with this device, keep it unlocked on the same router. Use **Send
   renewal request** to send the signed request without fetching history.
   Otherwise use **Renew inbox** for a private code. The queue review
   selects the appropriate action for you. Replies stay on this device.

   Reopen the link and look under **Saved inboxes**. Choose **Renew
   1 inbox** or **Renew 2 inboxes** (up to four). Check the names beside
   **Ready to renew** when only some chats qualify. The shortcut selects
   ready inboxes that use the same router key as their shared history.
   It skips chats with pending replies or renewals. If a saved inbox and
   its history use different keys, **Renew this inbox** in the conversation
   directory prepares a private code instead.

   In Android Test `7dbd6bf57fde` and the next Linux build,
   **Find a saved conversation → Renew by private
   code** lets you choose up to four matching inboxes in one router
   group. The option appears when at least two can renew together.
   Compare the IDs and deadlines, then choose **Review**. Select the
   router, duration and reply sharing setting before confirming. Give
   each code privately to the original device. Review pending replies
   and unfinished renewals separately.

   If some or all addresses are missing, reopen the link on the private
   device. In newer development builds, **Saved inboxes → Review renewal
   for 2 chats** selects up to four ready chats from the same desktop
   with matching inbox and history router keys. Check the selected IDs,
   choose the router and duration, enter your passphrase and confirm.
   You can leave the address unsaved. Each chat keeps its current expiry
   until you receive its approval.

   If any chat has only a saved history router, reopen the link and
   look under **Shared history**. Choose **Renew 1 inbox** or **Renew
   2 inboxes** (up to four). Chats can renew together when they share
   the same original desktop and router key. A chat with a saved inbox
   address can join if that address also matches. Review the selected
   IDs and choose **Use matching history router**. Choose a duration,
   enter your passphrase and confirm. This sends the renewal requests
   without fetching history or sending queued replies.

   When access expires, the app keeps your place in a saved conversation
   and leaves open forms unchanged. If the deadline matches this device’s
   records, choose **Request a new inbox** from the page or the conversation
   list. On a private device, **Set up 2 inboxes** can include other eligible
   chats from the same desktop and router. Review the IDs, router and
   duration before sending. Each chat needs fresh approval. If replies or
   a renewal are pending, reopen the saved link to review them first.

   To choose chats manually, use **Send renewal request**. Under **Renew
   other inboxes too**, select up to three more chats with shared
   history on the same router. Check each full ID, choose one
   duration and confirm. Handle chats with pending replies or renewals
   separately. If any selected inbox is ineligible, the app saves no new
   requests. Once saved, each request travels separately. If one is
   missing, choose **Review retry or private code** beside that contact.
   Repeat steps 2 and 3 for each chat. The linked device keeps each old
   deadline until it verifies that chat’s confirmation in step 4.

   If the original desktop missed several renewals, reconnect it and
   reopen the link on the phone. Under the pending renewals, choose
   **Review retry for 2 renewals** (the count varies). Review up to four
   requests on the same shared route with matching durations and
   deadlines. Deselect contacts who already received the request.
   Check the router key, enter your passphrase and confirm. The phone
   resends the same requests without extending either deadline. Handle
   renewals with queued replies individually.

   If the old inbox has expired, look under **Finish inbox setup**.
   While approval is still possible, **Review renewal retry** or
   **Review retry for 2 renewals** can use a history router that
   matched when you requested renewal. Compare the address and key,
   choose **Use matching history router**, then confirm with your
   passphrase. Once the approval deadline passes, you can still
   check for confirmations from contacts who approved in time.
2. On the **original desktop**, [review requests by device](#review-a-request-on-either-desktop)
   and find the verified contact. Choose **Approve and send renewal** only
   if you just requested it. Match the
   full device ID, router and duration. Have the contact unlock their
   desktop on the same router. Confirm with your desktop passphrase.
   The app sends the signed approval once. Keep the fallback code
   private until the contact confirms receipt.
3. On the **contact’s desktop**, open **Review received requests** for the
   original account. Find the full device ID and choose **Review this device**.
   Verify the ID independently and check the router and requested duration.

   - For an active inbox, choose **Accept received renewal**. If old texts
     are waiting, have the linked device check its inbox and retry.
   - **Renewal without an active inbox** means accepting will start
     delivery to that device. Confirm with your contact that they requested
     it. Choose the matching duration and **Start inbox and confirm**.
     Receiving the request alone starts no delivery.

   Both options require consent and the contact’s passphrase. The original
   desktop can now go offline. Keep the contact’s desktop unlocked on that
   router for up to one minute while it sends confirmation.
4. On the **linked device**, choose **Check for confirmation** within
   that minute. Enter the same pinned router. To collect the setup
   signal and incoming texts in the same visit, select **Receive setup
   and new texts after renewal**. You can also select **Save this router**
   for the new grant. Enter the device passphrase, review and confirm.
   Keep the app open for up to seven seconds for confirmation and up to
   seven more for the optional inbox check. **Finish renewal** offers
   the same check after verifying a private confirmation code.

   In the next build, use **Find a saved conversation → Check renewal
   confirmations** to choose up to four matching inboxes from a group
   you renewed together. The option appears when at least two match
   and their router addresses are compatible. Compare the full IDs
   and **Finish by** times. Choose **Review** and check the router
   before confirming. Changing the search requires a new review.
   **Review pending confirmations** retries only unfinished selections
   after you confirm again. Drafts stay queued.

   A missing confirmation leaves that renewal pending. Each verified
   renewal takes effect even if its inbox check fails. **Ready to send**
   means you can choose **Write a message**. The app can save the router
   only after receiving verified setup or a text. It leaves queued replies
   unsent.

   Texts stay unread by default. To read immediately, also select **Read
   new texts if only one selected chat has them**. This works for one
   inbox or a group. If exactly one selected chat has unread texts and
   its renewal and receive both succeed, the app opens the page containing
   its first unread text. Only that page is marked read on this device.
   For a group, you can instead choose **Read oldest activity in** for one
   contact. That inbox must also finish renewal and receive successfully.

   To check later, choose **Review renewed inbox**. If you kept unsent
   replies, **View queued replies** lets you review them locally first.
   **Receive only** keeps them queued. Confirm **Check inbox** with a
   fresh passphrase entry to collect texts and send retained replies in order.

   If you see both **Reply pending** and **Waiting for setup**, the
   renewal kept your drafts and the contact’s setup signal has yet to
   arrive. Choose **Receive only** to finish setup while keeping the
   drafts. If you missed the first minute, ask the contact to
   [retry setup](#retry-missed-inbox-setup). When setup finishes,
   **Reply pending** stays visible until the queue clears.

   To collect several confirmations, choose **Review pending confirmations**
   after sending the renewal requests. After a restart, look under
   **Saved inboxes** for **Review 2 confirmations** (up to four).
   This selects pending chats with the same unexpired inbox router
   address and key. Review the IDs and router.

   If only some chats have a saved inbox address, look under **Finish
   inbox setup** after reopening the link. Chats with the same saved
   history router can stay together while the old inbox is still active.
   Each chat keeps its old deadline until its own confirmation arrives.
   Also look here if you missed the first approvals or the old inbox
   address expired. Choose
   **Review 2 confirmations** or **Review confirmation**. If **Use
   matching history router** appears, compare the address and key
   before selecting it. The field stays empty until you select it.
   Enter your passphrase and confirm. This check leaves history sync
   off and queued replies on this device.

   After the old inbox expires, this shortcut requires a matching
   history router saved when you requested renewal. Forgetting or
   replacing that saved router removes the shortcut. The pending
   renewal remains available for a manual check.

   The shortcut can expire before the renewal does. If it is missing,
   choose **Check for confirmation** beside a pending chat, then select
   up to three more under
   **Check other confirmations too**. Check the full IDs and use the same
   pinned router for all of them. Confirm with your device passphrase.
   The app listens for all selected contacts at once. No replies are sent.

   Each chat shows its own result. **Review pending confirmations** selects
   only the unfinished chats from this check. If all confirmed and none
   has a queued reply, **Review renewed inboxes** prepares the next inbox
   check. If all confirmed and any chat has queued replies, choose
   **Receive only for 2 inboxes** (up to four) to listen without sending
   those replies. If setup is still pending or a receive failed, choose
   **Recheck 1 inbox · Receive only** (or the count shown) to select just
   those confirmed inboxes. Review the selection and enter the passphrase
   again. Use **Review pending confirmations** for unconfirmed renewals.

##### Retry a missed renewal confirmation

If the linked device still says **No confirmation received** after the
first minute, the contact can retry even after restarting the app.
The original desktop can stay off.

1. On the **contact’s desktop**, [review received requests](#review-a-request-on-either-desktop)
   for the conversation. Choose **Review retry** beside **Retry renewal
   confirmation**, or select that action manually. Compare
   the full linked device ID and enter the original pinned router.
   Confirm with the desktop passphrase. Stay connected and unlocked.
2. On the **linked device**, choose **Check for confirmation** before
   the retry deadline, then **Check inbox**. If you kept unsent replies,
   finish confirmation before the old inbox expires.

This resends the same encrypted confirmation and any missed setup
signal for up to one minute. Queued texts and the new inbox’s original
expiry stay in place. A verified setup or text receipt ends the retry.
This works for **Accept received renewal** and **Accept and send
confirmation**. If the contact used **Accept an inbox renewal** for a
private exchange, use the private confirmation code instead.

##### Use private renewal codes

If sharing is off, choose **Renew inbox** in step 1. Give the request
code privately to the original desktop and enter it under **Approve my
linked inbox** in step 2. The same fallback code appears when sending
over the router. Sending does not confirm receipt. If no matching request
arrives, retry with the same settings or use that code. Retrying keeps
the original deadline. Stopping history sharing removes any request
waiting on that route.

If the approval is missing, retry step 2 while the previous inbox is
active. To skip delivery, choose **Approve received renewal** in step 2.
Give the approval code privately to the contact. They can enter it under
**Accept and send confirmation** or use **Accept an inbox renewal** for
a private code exchange. All three acceptance options show a confirmation
code. Enter it under **Finish renewal** on the linked device before the
new grant expires if the confirmation does not arrive.

If you close the app between steps, reopen the link with the device
passphrase. Under **Linked inbox · Preview → Pending inbox renewals**,
check the full contact ID and choose **Check for confirmation** or
**Finish renewal** beside it. Re-enter the router and device passphrase
and confirm consent. Only **Finish renewal** needs the code.

The contact must accept within **15 minutes** of the original request.
**Finish by** is the deadline to confirm an accepted renewal. For a day
request you can still finish after the old inbox leaves the saved list.
Older pending requests may show only **Finish by**.

In development builds, if you requested two to four renewals together,
you can recover their private codes together after restarting. Under
**Pending inbox renewals**, choose **Review 2 private renewal codes**
(the count varies). Check the full IDs, deselect any extra chats and
enter the original router. Confirm **Get selected private codes** with
your device passphrase. Choose **Show private request** for each
contact. The codes remain local. The duration, reply sharing choice
and original deadlines stay the same. This works even after the old
inboxes expire, while the approval window is open. Requests from
different groups and renewals with queued replies stay separate.

If the original desktop missed the request, choose **Review renewal
retry** while the approval window is open. To show the request again
without sending it, choose **Review private renewal code**. In the next
build both options appear together for a chat with a shared route. On
earlier builds, select **Renew inbox** for that chat if the code
shortcut is missing.
Check the contact and router, then enter the device passphrase and
confirm. The app keeps the original duration, sharing choice and any
reviewed drafts. Retrying never extends either deadline. If the device
list changed, [check whether the contact already accepted](#review-a-request-on-either-desktop)
before requesting fresh sharing approval.

If the confirmation is lost, have the owner share the **same approval**
code privately. The contact can enter it again while the new grant is
valid. This preserves queued texts and the expiry.
**Accept and send confirmation** starts another minute of retries. The
separate one-minute setup signal starts only on first acceptance. If
you miss it, have the contact send a new plain text and check again.

If the contact **never accepted**, wait until the 15-minute setup window
ends. Choose **Review discard** beside the pending day request or select
**Discard renewal**. Check the contact and router, confirm that the
contact never accepted, then discard and start again.
A pending 15-minute request expires on its own. Discarding an
accepted request can interrupt delivery until expiry.

The Linux terminal uses the private code exchange and stopped profiles.
Run one command per step on the indicated device.

```sh
wbg device chat renew-inbox "$HOME/wbg-link" renewal-request
wbg device chat approve-inbox /path/to/alice-vault renewal-request renewal-approval
wbg device peer replace-inbox /path/to/bob-vault renewal-approval renewal-confirmation
wbg device chat finish-inbox "$HOME/wbg-link" renewal-confirmation
```

Use `wbg device chat cancel-inbox "$HOME/wbg-link"` only for an
unaccepted draft after the setup deadline.

### Save linked texts in both accounts

This Linux development option saves delivered texts on Alice’s linked
device and in Bob’s ordinary conversation. Bob’s account also queues
an encrypted copy for Alice’s original desktop. **Use disposable accounts.**
Storage, retry and delivery after unlock passed through a Linux loopback
router on a test VM.

Use the same [three profiles and pinned test router](#test-linked-texts-through-one-router).
Choose this option at the start of a new exchange. All three terminals
must agree to save the conversation. Check the router key, verified
account and linked device IDs before typing `SAVE`. A temporary session
cannot be converted into a saved one.

1. On **Alice’s linked device**, run
   `wbg device chat request-sync "$HOME/wbg-link" request-folder`.
   Give the encrypted request folder to Alice’s original desktop.
2. On **Alice’s desktop**, run
   `wbg device chat approve-sync /path/to/alice-vault request-folder approval-folder`.
   Give the approval folder to Bob. Alice can close her original vault.
3. On **Bob’s computer**, run
   `wbg device peer accept-sync /path/to/bob-vault approval-folder`.
4. Run `wbg device chat sync "$HOME/wbg-link"` on the linked device
   and `wbg device peer sync /path/to/bob-vault` on Bob’s computer.
   Bob sends first. **Delivered** means the other endpoint saved the
   text. Alice’s original desktop may still be offline.
5. Enter `/quit` before reopening a profile. On the linked device, use
   `wbg device history-open "$HOME/wbg-link"` and select Bob. On Bob’s
   computer, reopen the ordinary conversation with Alice.
6. Reopen and unlock both regular Linux clients on the same pinned
   router. The sender of the account copy is Bob’s regular client.
   It retries automatically while both sides have permitted tunnel
   routes. Check Alice’s regular conversation for each text once.

The grant allows new texts for 15 minutes. Both the linked device and
the verified contact sign each saved text. Queued copies can arrive
after the grant expires. The original must still recognize the grant
and approve the device. Blocking a contact or applying a signed
revocation cancels pending copies at the affected endpoint. Ordinary
history already saved on either account remains. Forgetting a linked
copy ends its saved session on that device.

To receive new texts while the desktop is off, use a separate
[inbox grant](#receive-ordinary-texts-while-the-desktop-is-off).
To refresh another authorized device,
enable [automatic history updates](#sync-desktop-texts-to-linked-devices)
for that device and contact, or use [manual catch-up](#catch-up-on-a-full-conversation).
Both reconcile matching IDs. Android supports offline codes and a
separate [foreground inbox check](../wobbegong-android/README.md#check-a-linked-inbox-with-the-desktop-off).

### Switch browsers on an existing desktop or headless host

**Keep your last working browser and Wobbegong open.** If the vault is
unlocked, go to **Account and Vault → Vault Session Control**, enter the
passphrase and choose **Unlock** to check it in place. A wrong passphrase
leaves the open vault unlocked. Clear the field after a failed check. If
you cannot confirm the passphrase, save anything you need privately before
you disconnect, lock or restart. There is no passphrase reset.

**A new pairing can immediately expose an unlocked vault.** Shared hosts are
unsupported. Use a separate trusted browser or browser profile. Pairing another
tab in the same profile can replace the current session. If you confirmed
the passphrase and want to require it again before showing messages, choose
**Lock Vault** first. This locks the vault for every paired browser.

Run one of the following commands on the original host as the user running
Wobbegong. For the default vault, use

```sh
wbg ui url && wbg ui access-code
```

For a Linux headless service with an explicitly selected vault, use

```sh
wbg --service-vault ui url && wbg --service-vault ui access-code
```

For a named profile or custom folder, put the original `--profile NAME` or
`--data-dir DIR` before `ui` in both commands. [Check the headless vault selection](../../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#pair-a-headless-client)
if unsure.

Open the printed address locally or use the workstation end of your
[SSH tunnel](../../README.md#headless-client). Keep the browser port private.
Paste the one-use code within five minutes. A new code replaces any unused
manual code. If prompted, choose **Existing vault** and enter the original
passphrase. Seeing messages without a prompt does not verify the passphrase.

Check the account ID and recent messages in the new browser. To retire the
old browser, choose **Disconnect this browser** there. If you no longer have
that browser, use `wbg ui sessions` on the host and compare the listed IDs
with **Browser session** in **Account and Vault**. Only revoke an identified
old session with `wbg ui revoke-session ID`. Apply the same vault options as
above. Avoid `wbg ui revoke-access` while you rely on an open session because
it disconnects every browser.

### Development launchers

The optional Python gateway is for local testing on a trusted single-user
workstation. For a custom vault directory, pass the folder containing both
`vault.db` and `vault.salt` with `--data-dir`.

```bash
# Experimental self-contained desktop binary (embedded daemon + UI, offline by default)
cargo build --release --locked -p wbg-daemon --bin wobbegong
./target/release/wobbegong

# Optional: Run a second isolated local account profile concurrently
./target/release/wobbegong --profile second-user

# Alternative Python gateway launcher (attaching to or spawning wbgd)
python3 clients/wobbegong-secure/launch.py --data-dir /tmp/wbg-node --ui-port 18420 --no-browser

# Run full client & gateway verification suite
python3 clients/wobbegong-secure/test_client_ui.py

# Run real headless Chromium E2E suite against live 3-node wbgd cluster
python3 clients/wobbegong-secure/test_real_browser_e2e.py

# Run repository documentation & local-link integrity validator
python3 scripts/check_docs.py
```
