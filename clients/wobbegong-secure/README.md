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
  - Pure-DOM zero-`innerHTML` Markdown & fenced code block renderer (with 1-click
    `Copy`), `Ctrl+K` / `Cmd+K` quick switcher & local message search, unread
    count badges + WebAudio notification chime, and 16-emoji reaction picker.
  - Pairing and the app follow the system appearance by default. Use **Theme**
    to choose Midnight OLED, Bioluminescent Reef, Abyssal Slate or Daylight,
    or switch back to System. The browser remembers the choice for this
    Wobbegong address and port.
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
automatically when supported. For headless access or manual pairing, run
`wbg ui access-code` on the host with the same vault options and paste the
one-use code into the browser within five minutes. Use the embedded headless launcher
for browser access over SSH from a trusted workstation. The current cookie
session is not admitted on a shared host. The optional Python gateway
is for local testing on a trusted single-user workstation. For that gateway
and a custom vault directory, pass the folder containing both `vault.db` and
`vault.salt` with `--data-dir`. [Find your vault after reinstall](../../README.md#find-your-vault-after-reinstall)

**Keep the original vault and its passphrase.** Pairing gives a new browser
access to the same host. It does not transfer the account to another device.
Do not run duplicate vaults or roll back a stale copy. That can reuse message
keys or undo deletions. A router cannot reset a passphrase or supply the vault.
The separate native recovery tools use a different account format.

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
