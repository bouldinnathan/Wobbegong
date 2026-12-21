# `clients/wobbegong-secure` — Wobbegong Secure (`WBG0`) Client

Experimental end-to-end encrypted desktop/web client wired to a local `wbgd`
(`crates/wbg-daemon`) endpoint over numeric IPv4 loopback
(`127.0.0.1:<port>`). It is a private-Alpha candidate, not a reviewed release.
Ordinary daemon builds also limit overlay binds and peer connections to
`127.0.0.1`. Cross-VM development on disposable guests requires an explicit
`wbg-daemon` build with `--features experimental-remote`; that build is not
admitted for human or production use.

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
    to be reachable. The client also supports strict consent-gated link
    unfurling (`"Unfurl Link Preview (Consent Required)"` — never auto-fetched).
  - **GIF** beside the compose box searches three bundled Open Doodles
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

## Transfer browser settings

1. Unlock Wobbegong and open **Account and Vault → Transfer browser settings**.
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
