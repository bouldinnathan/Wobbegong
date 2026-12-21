# Wobbegong delivery plan

Updated **2026-11-21** by owner direction. The objective is a usable encrypted
Alpha, followed by a Beta shaped by human feedback and then a reviewed public
release. The first functional E2E implementation is on `e2e-complete`; `dev`
is the working integration line, `testing` retains disposable-VM staging tools,
and `main` is reserved for an owner-approved human release.

Run `python3 task.py` for live work state. The ten-task starting baseline is in
[the progress board](project-tasks.v1.json). A new task needs a product reason
and expected cost; growth above 10% of that baseline needs explicit
justification. Progress is demonstrated user behavior and fixed defects, not
the number of tasks or receipts.

## Alpha: first usable private build

The first path is two independent pseudonymous accounts, a bounded invitation
with key confirmation, encrypted text DMs in both directions, honest delivery
states, and delivery after restart or a temporary disconnect. Local account
data is encrypted. Carrier nodes see only sealed envelopes and never hold
content keys. The UI must report lock, offline, failed-send, and recovery-loss
states clearly.

Contact invite codes expire 24 hours after issue. A vault can have up to 16
unused codes at once. Both peers enforce the deadline, and the issuer reserves
a different one-time key for each active invite across vault reopen. Generate
a new code for invitations created before expiry support.

Open **Create invite** and use **Revoke** beside an unused code to withdraw it.
The issuer retires that code's key immediately and publishes a signed notice
through connected relays. A recipient who cannot reach the notice may still
see a provisional contact from the original code. The issuer will reject the
handshake. Existing contacts keep their conversations. On the CLI, use
`wbg invites list` and `wbg invites revoke INVITE_ID`.

Locking the vault cancels an invite or handle lookup that is still waiting
on the network. Once you unlock again, submit the code or handle again to
resume. Contact setup that already committed may finish delivering its sealed
handshake. The previous session's invite code or contact response is suppressed.

In the DM sidebar, choose **Create invite**, generate a code, and copy it
to share privately. The recipient chooses **Accept invite** and pastes it.
The recipient's client opens the safety-code comparison after adding the
contact. The inviter opens **Verify 60-Digit Code** once the contact appears
in their conversation list. Compare the 12 groups of five digits in person
or exchange them over another channel you trust. **Copy** copies the full
code. Enter the code your contact gives you in the empty field. If the
codes differ, stop and check who you reached before sharing private
information. A match marks the contact verified on that device. Each person
verifies separately. Choose **Verify later** to leave the contact unverified
and return through the conversation header. Codes can be pasted as 60 digits
or in groups separated by hyphens or spaces.

Long WBG0 codes in messages, identifiers in the security inspector, and
generated contact and Space invites show short previews. Use the preview or
its **Copy code** button to copy the full value. If clipboard access is denied,
Wobbegong selects the value in a temporary read-only field.

New DMs carry a receipt key inside their Double Ratchet ciphertext. Delivery
and read receipts use that key to authenticate the two accounts, message ID,
and reported state. Both endpoints need the updated build to confirm new
messages. Legacy unsigned receipts leave the message in its existing state.
When you read a received DM, the daemon saves the local read state and its
pending authenticated receipt together. The receipt can retry after the vault
is unlocked following a restart. The sender's read indicator advances once
their client verifies the receipt.

Queued DMs persist across restart and continue retrying with a backoff
capped at 30 seconds. A verified receipt or an authorized
deletion clears the queued copy. History indicates when delivery is
unconfirmed and a retry copy is unavailable.
When the local client is reachable and no peers are connected, the DM
composer explains that encrypted sends queue on the device and offers
**Pending delivery**. A separate notice appears while live updates are
reconnecting because the displayed delivery state may be delayed.
Open **Pending delivery** in the DM sidebar to see unconfirmed messages across
all conversations. The open page updates when a listed message's delivery
state changes, when a message on it is deleted, and when the browser
reconnects. Choose **Older messages** to page back or **Refresh** to check from
the newest page. **Open message** jumps to the saved conversation.
Use **Retry delivery** in the list or conversation, or `wbg dm retry MESSAGE_ID`,
to bring a saved send's next attempt forward. The delivery worker sends the
existing encrypted packet. Only a verified recipient receipt confirms delivery.

The main composer keeps unsent text, reply targets, and link previews with
their original conversation. Returning to a conversation restores its draft
while the vault is unlocked. A send response leaves drafts in other
conversations and newer edits intact. Locking the vault clears these drafts.
If the browser loses a DM send response, sending that draft again unchanged
reuses the local operation. The vault returns the original message if it
already queued it, including after a daemon restart. This applies while the
browser still has the draft. Check history after locking or reopening the
browser, which clears the draft and its operation ID.

Link previews and YouTube eligibility checks require explicit consent while
the vault is unlocked. Locking the vault cancels pending checks. Unlocking
again starts a new session, where the user can request a fresh preview.
An HTTPS preview requests metadata from the selected site using certificate
validation and checked DNS answers. The request includes the path and query,
and the preview inspects at most the first 32 KiB of the response body.
HTTP links get a local card. The client also shows a local card if the HTTPS
site redirects or its metadata is unavailable.

Open **Search** and choose **Search saved DMs** to find text in any direct
conversation in the unlocked vault, including conversations unopened since
restart. Choose a conversation or search all DMs. Results show up to 32
matches at a time with a preview around the matching text. Choose **Older
saved matches** to continue or **Newest saved matches** to return to the
first page. Select a result to open its conversation at that message.

A DM opens with its latest 32 saved messages. Choose **Load older messages**
to add the previous page. Saved search results and **Open reply target** open a
page at the selected message. Choose **Go to latest** to return to the current
conversation. Loading history reads the local unlocked vault.

**Alerts** turns on sound and requests browser permission for desktop
notifications. Desktop notices say only “New message” under the app name.
In a DM, choose **Mute alerts** to silence that conversation's sound and
desktop notices. Unread badges still show. The encrypted vault saves that
choice across browser sessions and daemon restarts. Choose **Unmute alerts**
to resume alerts when the browser's **Alerts** switch is on.

DM badges count saved incoming messages that still need to be read. The
browser reloads the counts from the unlocked vault after reopening or
reconnecting. Viewing a history page marks its displayed messages read.
Unread messages on older pages stay in the count until you view those pages.
Choose **First unread** in a DM to jump to the oldest unread message and
continue from there. Each jump opens up to 32 messages, starting at that
message. Choose it again if unread messages remain, or use **Go to latest**
to return to the live conversation.

The merged E2E code also contains media, spaces/channels, calls, and screen
sharing. Those features are implementation candidates. They do not become
Alpha promises simply because they compile or have component tests. We will
fix the user path first and choose the smallest useful invited-human scope.

Before inviting people, provide a safe recovery path, simple invitation entry
point, installation and cleanup instructions, and explicit permission for
each tester and build.

The owner approved a fresh start for private Alpha. Invitees will create new
device-bound accounts and verify new contacts. There is no migration of WBG0
test identities and the legacy portable snapshot format is retired.

Recovery requires an unlocked trusted device with recovery authority. The
first device has that authority. Giving it to a replacement or additional
device requires a separate approval. The replacement creates a short-lived,
single-use offer. The trusted device approves the offer and selects any DM
history to transfer. The replacement confirms the resulting account before
activation and starts fresh messaging sessions. Ratchets, counters, replay
windows, and writer epochs are never cloned.

Selected DM history transfers on a best-effort basis. Report which history
arrived. Account authorization and device verification remain mandatory for
every transfer. Losing all recovery-capable devices ends device recovery.
Users can revoke a lost device with a signed update that takes effect as peers
accept it. Copies already saved on that device stay outside remote control.
The opt-in Linux recovery command can revoke a device and encrypt the complete
signed history to an active device in a verified contact's saved record. The
receiver can apply the encrypted notice to its existing pin without entering
account or device IDs. An export that requests a receipt saves the exact
ciphertext in the original device's vault for retry after restart. The
receiver can return a device-signed, encrypted receipt after applying the
notice. Verifying it clears the matching pending entry. The opt-in recovery
command can exchange the notice and receipt over a manually provisioned
private QUIC path. It can retry pending notices on that path with a durable
delay and finite attempt budget. A receiver can keep that path listening
across exchanges and release the vault between notices. The opt-in source
installer and Linux user units support a manually paired headless receiver
and retry worker. The retry worker can choose among explicitly configured
private paths for the same verified contact device and continue its saved
schedule across restart. The desktop recovery window can review and revoke
another active account device from a recovery-capable profile. With an
explicit private path file or index, the desktop and headless tools can
queue encrypted notices for verified contact devices. An opt-in Linux user
timer can resume delivery after the window closes when it can open the vault.
The authenticated launcher can also deliver queued notices through its
already-unlocked selected slot when started with explicit private paths.
An authenticated recipient can listen on one explicitly configured pinned
private path after its selected slot unlocks, apply a notice through that
native owner, and return a sealed receipt after the signed update commits.
Lock, profile selection, and Detach stop the listener. Network discovery,
ordinary distributable packaging, and human release admission remain open.
[ADR 0012](adrs/0012-default-deny-authorization-and-recovery.md) specifies the
device and recovery model. The client integration and release review are open.

The native recovery candidate can review the account on the replacement
before installation. Confirmation requires an independently verified account
and the exact reviewed transfer. The trusted source can choose to transfer
account access alone, including when there is no history available. Account-only
recovery enrolls the replacement without transferring contacts or messages.
The opt-in Linux installer includes a Wayland recovery window for configured
profiles. Its trusted device reviews account-only or selected-history offers.
Its replacement prepares an offer and verifies the exact reviewed transfer
and independently supplied account code. Account-only recovery and recovery
filtered by conversation and inclusive UTC date passed in the installed
window on disposable Ubuntu Wayland. The installed authenticated profile
screen on disposable Arch Wayland opened recovery for the selected slot
after the regular renderer exited and released the vault.
[Native recovery guide](NATIVE_DEVICE_RECOVERY.md)

The existing local encrypted vault can reopen after a reinstall when the
client finds its database and matching salt file and the user unlocks it.
If the files disappear after the daemon finds or creates a vault, the login
screen shows a red invalid-vault notice and disables account creation in that
folder for this run. Restore the original files and choose **Check vault files
again** to unlock.
Default public relay connection stays off until reviewed endpoint and path
encryption meet the existing production-send boundary. The
[A-04 boundary review](ALPHA_SECURITY_BOUNDARIES.md) admits ordinary Linux
daemon control and overlay traffic on numeric loopback and separately opted-in,
pinned private recovery traffic. It does not admit cross-host WBG0 messaging or
public relay hosting. Disposable guests can
exercise the encrypted development seam by explicitly building `wbg-daemon`
with `--features experimental-remote`. Ordinary daemon builds refuse external
overlay binds and peers before connection. This development feature grants no
human or production release authority. The plaintext local prototype remains
numeric-IPv4-loopback-only.

The desktop and headless launchers reconnect to explicitly selected pinned
relays after the vault is unlocked. Unlock opens local history while
reconnection, directory publication, and buffered delivery continue in
the background. Account creation saves and opens the vault before attempting
the chosen relay. Lock takes effect while that relay setup is still running.
Only a subsequent unlock can open the saved vault again.
Public `user@domain` handle claims are off by default. Starting `wobbegong`
or `wbgd` with `--publish-public-handles` opts into publishing a guessable
card containing identity and route metadata. Removing the flag stops renewal.
Development builds can also [withdraw a handle](ALPHA_SECURITY_BOUNDARIES.md#public-handles-in-development-builds)
from previously tracked routers. Updated readers reject cards after 24 hours.
Invitation codes and verified-contact routes do not require public handle
publication.
If the request ends during preparation, account creation can be retried.
Once account creation commits, the saved identity and its initial keys are
ready to unlock even if the browser missed the response.
If the daemon stops during disk setup, use the same vault folder on the next
launch. An unfinished setup with its matching salt still offers **New
account**. Once the database is published, the client offers **Unlock** and
reopens the saved account.

The desktop and headless launchers show a pairing page at their loopback URL.
The owner uses `wbg ui access-code` with the same vault selection to issue one
five-minute code through the private daemon IPC. A successful submission
consumes the code and grants a browser session. An SSH port forward still
requires the code. If the vault is locked, unlock it with the vault passphrase
after pairing.
Run `wbg ui url` with the same vault selection to read the currently bound
browser address through owner IPC. Use `wbg ui url --port` for a numeric port
in an SSH forward. You can look it up before or after issuing a pairing code.
Run `wbg ui cancel-code` with the same vault selection to cancel the currently
unused code. Existing browser sessions and the vault's lock state continue.
If someone already redeemed the code, use `wbg ui sessions` to find the
session and revoke it.
Each browser receives a separate session. Up to 16 browsers can be paired.
Use **Disconnect this browser** in **Account and Vault** or on the locked
screen to end its requests and return to pairing. Other browsers retain their
sessions and the vault keeps its current lock state. Headless browser requests
use the paired cookie. Owner commands continue through private IPC.
Run `wbg ui sessions` on the host to list session IDs and how long they have
been paired. The browser displays its ID in **Account and Vault** and on the
locked screen. Use `wbg ui revoke-session ID` to cut off that browser's active
requests and revoke its cookie. Other paired browsers and unused pairing codes
keep working. Development builds after v0.1.4 also list `live` for each
browser. This reports a current authenticated event stream. An idle or
closed browser can reconnect until its session is revoked.
Locking the vault ends the current view in each connected browser and clears
local drafts and decrypted media. The event stream reports a lock generation
separately from queued chat events. A browser that reconnects after missing a
lock clears its old view before applying queued events. The daemon then closes
paired event streams. Pairing remains valid, but the gateway reports the
browser as locked and refuses private requests until that browser enters the
vault passphrase, even if the host or another browser has reopened the vault.
Only a browser with access to the current vault session can lock the vault.
The owner can still lock it through the host CLI.
When the daemon is already unlocked, it verifies the passphrase against the
active vault. Reopening a browser view keeps ongoing calls and media in the
current session. Locking the vault still ends that session for every browser.
An earlier account creation or unlock response cannot override a lock the
browser has already observed.

Development builds add **Check passphrase** to **Account and Vault**.
This action requires access to the open vault. It checks the current
passphrase without unlocking, starting a new browser session, changing
the account or dropping calls. A lock invalidates access for every
browser, including a browser waiting for the check. The CLI equivalent
is `wbg account check-passphrase`. It prompts privately and rejects a
passphrase supplied as a command argument. A successful check cannot
restore missing files or enroll a replacement device.

If an event stream falls behind the daemon's queue, the daemon closes it so
the browser can reconnect. On reconnect the browser refreshes its Space list
and the selected channel's saved history before applying queued events. A
Space removal discovered during that refresh also clears its cached search
results. A blocked event write gets up to ten seconds before the stream closes.
Video writes use the same ten-second limit. Fixed browser and CLI responses,
including attachment downloads, close the connection if their bytes cannot
be sent within 60 seconds.

If automatic discovery finds multiple vaults, desktop and headless startup exit
before opening a browser listener. Run `wbg vault list`, then select the same vault
with `--profile NAME` or `--data-dir DIR` on the launcher and the CLI.
A service configured to use an existing vault keeps that selection. If
`vault.db` or `vault.salt` becomes unavailable, it reports the vault as
invalid and refuses account creation there. Restore the files to the same
folder to check and unlock the existing vault again.

**Lost or untrusted browser**

Use a trusted terminal on the host as the owner of the running vault. Keep
the same vault selection on every command, including `--service-vault` for
an explicitly selected headless vault. If you can identify the browser in
`wbg ui sessions`, use `wbg ui revoke-session ID` to disconnect just that
session. If you cannot identify it or a pairing code may have leaked,
revoke all access.

- `wbg ui revoke-access` ends all browser sessions and cancels unused pairing
  codes. It leaves the vault's lock state unchanged. Development builds
  confirm revocation and show both counts when the host supplies them.
  Check `wbg ui sessions` for the same vault if the result is unclear.
- In development builds after staged v0.1.4, the owner-only `wbg ui lockdown`
  revokes all sessions and pending manual and desktop pairing codes, then
  locks this vault. Check the reported counts and lock confirmation.
- To replace a lost browser immediately on that same trusted host, use
  [the one-step replacement](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#replace-a-lost-browser-on-the-original-host)
  in development builds. The new browser needs its own passphrase unlock.
- On older builds, run `wbg ui revoke-access` followed by `wbg account lock`.
  Check both results. Locking alone leaves browsers paired.

If safe, confirm the passphrase before locking your last open vault. After
lockdown, the owner must issue a fresh pairing code for a trusted browser,
which then needs the vault passphrase. Revocation cannot erase prior copies,
rotate account keys or secure a compromised host. Warn trusted contacts
through another channel if someone may have impersonated you.

The local browser and CLI APIs share two slots for requests above 128 KiB and
chunked uploads. A third large request gets a retryable busy response. Small
fixed-length requests such as vault status and lock use no upload slot.
Browser and CLI file downloads, GIF previews, and opening saved Discord
channels or messages share two additional slots through the response write.
Full attachment downloads use the existing 64 MiB ciphertext limit.
Up to two automatic on-device previews can wait for a slot. Locking the
vault cancels those waiting previews. Busy downloads can be retried.
Status and lock use neither response slot.
The browser gateway and owner IPC each cap active connections at 64.
Both listeners reject conflicting body-length declarations and repeated
authorization headers before dispatch. A chunked upload must arrive through
its final blank line. Optional trailers are consumed within the header size
limit and cannot affect authorization or routing.
On Unix, the CLI and development browser gateway read the daemon's control
file only when it is a private regular file owned by the current user and
has one link. The descriptor is limited to 4 KiB. A link to the entire vault
directory still works. Restart the selected daemon if you need it to
recreate its control file.
Daemon startup and offline media compaction also validate the vault's
`daemon.lock`. On Unix it must be a private regular file owned by the
current user with one link. On Windows it must be a regular file without a
reparse point. A link to the vault directory uses the same lock as the
original path.
Vault discovery validates and reads the opened database and salt files.
SQLCipher opens the database after resolving the vault directory, with
its link check enabled for the database path.

A node keeps its transport identity in `hop.key`. An unreadable or unsafe
key file stops startup so peers can use the original pin after repair.
Restore the original 32-byte regular file. On Unix it must have one link,
belong to the service account, and have no group or other permissions.

Use regular files for saved media limits and the home server setting. On
Unix they must belong to the account running Wobbegong, with write permission
limited to that account. Wobbegong skips an invalid `server.json` and accepts
at most 4 KiB. The optional YouTube API key uses a private regular file and
on Unix also requires one link and owner-only permissions.

Startup can try up to four endpoints at once, giving each
pinned handshake two seconds. An available standby can carry traffic while
another handshake is still pending. Relay hints can help find other routes
during the session.
With saved relay reconnection enabled, a background retry can restore a
missing saved standby after unlock while the working relay remains primary.
The retry uses the saved key and the existing bounded handshake.
Automatic connections to a saved address require this setting and an unlocked
vault across bootstrap, mesh discovery, contact hints, and verified routes.
Locking the vault while such a connection is negotiating prevents its
installation when negotiation completes. Explicit relay selection and the
reconnect loop of an already negotiated tunnel keep their existing rules.
When a connected TCP relay tunnel closes or errors, the
client stops advertising that relay as connected. If another relay tunnel is
live, the client selects it for new routes and republishes the inbound route.
A selected home domain stays the same. The original tunnel can still
reconnect using its pinned key. When both contacts have verified each
other and are on an updated build, an undelivered DM can retry through a
new inbound tunnel even if both contacts had used the failed relay.
The mesh dialog and local `wbg status` identify the primary, standby, and
unavailable relay addresses. Saved addresses stay visible during a failed
connection or startup handshake, alongside the saved reconnect setting.
After unlocking the vault, choose **Reconnect saved relay** on an unavailable
saved row, or pass its exact `saved_spec` to `wbg peers reconnect`. The
command uses the saved address and key. It can restore a standby while
automatic reconnect is off and keeps the working primary and home domain.
Choose **Make primary** on an authenticated standby or run
`wbg peers prefer 'HOST:PORT#KEY'` with its `prefer_spec`. This uses the
existing connection, updates the published inbound route, and brings queued
sends forward for retry. The selected home domain and saved relay pins stay
in place. The choice lasts until another selection, normal failover, or a
daemon restart.
Clients publish encrypted route announcements for verified contacts.
Each direction has a separate opaque record, and the recipient checks the
author's verified identity signature and remembers the highest accepted
sequence across restarts. The retry uses the refreshed route when its
relay tunnel is available. With automatic relay reconnection enabled, a
client can establish a bounded, pinned tunnel to a new numeric relay
from the verified route. Any existing operator pin must agree. Relays can
observe record access. The records keep contact identities and route contents
encrypted.
First sends and live typing and watch signals can also use that signed route
when the stored relay tunnel is gone. The sender checks the vault's saved
announcement before asking connected relays for a newer one.
To retain a discovered relay, open **Mesh → Save for reconnect** on its row.
Compare the key with the operator and choose **Save pinned relay**. The
current route and home domain remain in use. The CLI shows the full spec as
`save_spec` in `wbg status`. Use `wbg peers save 'HOST:PORT#KEY'` after checking it.
Saved pins come from explicit selections. `--offline` skips automatic
bootstrap, saved-relay startup connections, and discovery of additional
relays through mesh gossip or contact hints. Manual relay selection remains
available, and an existing tunnel can reconnect to its own pinned endpoint.
Start `wobbegong` or `wbgd` with `--no-relay-discovery` to allow saved reconnect
after unlock and explicit startup or manual connections. This turns off
learning new relays from mesh gossip, contact hints, and verified contact
routes. Mesh and `wbg status` report the discovery setting.
Entering a saved address uses its existing key. Startup, mesh discovery and
contact hints honor saved keys. Compressed and expanded IPv6 spellings share a
pin, as do IPv4 and IPv4-mapped spellings of the same numeric endpoint.
The original address spelling still governs transport admission and saved
handles. If the saved key file becomes unreadable, contains invalid entries,
or assigns different keys to the same numeric endpoint, the daemon pauses new
outgoing connections. Mesh and
`wbg status` show the problem. Restore the valid `relays.json` in the selected
vault directory to resume connections. Existing tunnels retain their
negotiated identities. Use a regular file for `relays.json`. On Unix it must
belong to the Wobbegong service account, with write permission limited to that
account. To replace a saved key, confirm the new
`host:port#key` with the operator and explicitly select it. The daemon stores
the authenticated key before it makes a newly selected tunnel available for
routing. Once the replacement is saved and connected, Wobbegong closes older
tunnels for that endpoint and releases their connection slots. If the
replacement fails authentication or storage, the previous tunnel stays open.
Each vault can save up to 16 addresses. With a full list, a new explicit
relay selection is refused before dialing. If the peer's relay role is learned
during a manual connection, the same limit applies before installing the
tunnel. Saving a discovered relay also respects the limit. An explicit key
update at an existing address uses that address's current slot.
In **Mesh**, open **Remove saved relay** on an old entry and choose **Remove
saved entry** to free its slot. The CLI accepts the entry's `saved_spec` from
`wbg status` in `wbg peers forget 'HOST:PORT#KEY'`. Use the exact saved key.
The operation refuses to remove a newer replacement key. An open tunnel keeps
its negotiated key, and automatic discovery can find the endpoint again.

Automatic relay maintenance runs separately from message synchronization.
When a directory request is stalled, tunnel changes can still update the
displayed relay and the route used for new traffic.
A directory request that is waiting for a relay leaves the outbox free to try
routes that are already available. Invitation and Space lookups also run
separately from the persisted outbox. When a previously connected tunnel is
restored, the outbox can retry unconfirmed messages before their normal
backoff expires. It can retry up to four contact queues at once, keeping
each contact's retry order. A slow route lookup can occupy one slot while
other contacts use the available slots.
The client queries connected relays in parallel and can negotiate up to four
discovered relay tunnels at once. An automatic query or connection handshake
gets two seconds. Each relay must confirm its advertised key and complete the
sealed tunnel handshake before it becomes available for routing.
Each node retains up to 32 outgoing relay tunnels. Automatically discovered
relays can use up to 16 of those slots, leaving room for saved and manually
selected relays. Slots cover pending registrations and reconnecting tunnels.
After three failed reconnect attempts, a discovery-only relay releases its
slot. **Save for reconnect** keeps the relay eligible for continued retries
and frees its discovery allowance while retaining its overall slot.
Reconnecting a relay key uses its existing slot. An explicitly selected
replacement key at the same endpoint can reuse the slot after authentication
and a successful pin write. To add a different endpoint when all slots are
occupied, restart with `--offline` to turn off automatic discovery, then select
the relays you need.
On each connection the relay issues a 30-second registration challenge. The
client's key proof covers that challenge and a separate client nonce. The
relay consumes the challenge before registering the connection or opening
the mailbox. A reconnect uses a fresh challenge.

Updated relays and clients negotiate receipts for queued mailbox frames. The
relay keeps the batch within the mailbox quota until the same tunnel
acknowledges reading it. If the tunnel closes first, another connection can
receive the batch again. Frames queued after the batch starts stay available
independently. On a connection that supports fresh registration but omits the
mailbox receipt extension, the relay removes the batch after the socket writes
complete. The sender only marks a DM delivered after the recipient's
authenticated message receipt.

Internal test relays that listen on all interfaces announce the connection's
local address with the relay's listening port. Use
`wbgd --relay --relay-advertise-addr IP:PORT` in a disposable
`experimental-remote` build when an existing TCP forward uses a different
endpoint. The receiving relay checks the authenticated advertisement against
the source IP it observes. Clients confirm the key through the sealed tunnel.
`wbg status` reports the pinned `relay_peer_spec` separately from the local
`listen_addr`. The overlay admits up to 256 inbound connections per process,
including loopback connections through local port forwarders, and up to 64
per non-loopback source address. An unbound connection waiting for a
frame closes after eight idle seconds. A bound inbound tunnel has a 60-second
idle window and receives sealed keepalives every 20 seconds.

Relay forwarding accepts opaque tunnel handles. A numeric relay hop must
match the address and key of an active outbound relay tunnel. The relay
forwards on that connection and opens no socket for the requested hop. Each
relay admits up to 64 simultaneous forwarding jobs. To set up the outbound
link on a test safety relay, use `wbg --data-dir DIR peers connect NEXT_SPEC
--relay` with the downstream relay's pinned numeric peer spec.

Before choosing a two-relay path, the sender tries up to two connected safety
relays. Each check has a 500 ms deadline. If neither reports an eligible
link, messages use the recipient's entry relay directly. A hostname-based
entry also uses the direct entry path when the sender can resolve it. A
positive check is a routing hint. Only the endpoint's authenticated receipt
confirms message delivery. Update both clients and relays in the same test
maintenance window. An updated relay requires the fresh registration proof,
and the browser reports when a selected relay needs an update. Saved routes,
relay pins, and queued mailbox ciphertext can be reused after reconnect.

The daemon answers RPCs on the request stream using an ephemeral return key.
It drops calls with an out-of-stream reply route before running the request.
Independent public endpoint and path review remains open.

Encrypted attachments and Space history use an opaque replica handle derived
from the media key and ciphertext digest. Clients request replicas from relays.
The relay uses a separate storage key for each replica under the existing byte
quota, and its block RPCs refuse digest-addressed lookups. A relay sees the
bearer handle, chunk indexes, total encrypted length, and ciphertext. Content
keys stay at endpoints. Relays reserve room for a complete replica using up to
64 MiB and 32 staging slots in memory. Staging expires after 30 seconds without
progress. A single quota-checked transaction saves all chunks when complete.
Upload results count relays that acknowledged a complete copy.
They also count attempted relays and quota refusals. Updated relays report
the refusal inside the sealed reply. The result includes no relay storage
figures. Relay operators can see pending reserved bytes alongside committed
block usage and available bytes in local status. Committing a copy
converts its reservation into stored bytes under the same quota. Stale
uploads release their reservations. Full relays refuse new uploads.
Local status also reports how many staging slots are free and the current
byte ceiling for one new ciphertext copy after applying staging limits, disk
quota, the local reserve, and the upload pause setting.
On development builds, [routers and chat clients use separate folders](ROUTER_LINKS.md#keep-router-storage-separate-from-chat).
`wbgd --relay --relay-local-reserve-mib N` leaves a margin of N MiB
inside the router's media quota. The operator can see this margin and
remaining relay capacity in `wbg router status`.

On the host, `wbg media limit apply` changes the running cap to the saved
value. The daemon preserves stored ciphertext and checks active reservations
under the write lock before lowering the cap. Local status shows committed
usage, active reservations, and the applied limit.

Relay status also reports the number and ciphertext size of tracked live
copies. New undated copies and copies with recorded future deadlines count.
Earlier undated copies still occupy quota. The count is local to each relay.
On the host, `wbg media relay-uploads pause` stops admission of new copies
while serving live ones. Uploads already staging can complete. The pause
survives restart. Use `wbg media relay-uploads resume` to reopen admission.
An updated sender reports a relay that refused new uploads during the pause
and continues to other eligible relays within its attempt limit.

Headless relays can set `--relay-retention-hours N` with `--relay` to expire
new opaque copies. The relay stamps its own wall-clock deadline when it
commits the complete ciphertext. Older copies keep their original policy,
and identical retries return the original deadline. Expired copies stop
serving. If a new upload would exceed the quota, the relay tries one
bounded batch of expiry cleanup before refusing it. Periodic cleanup
reclaims additional expired copies. The local operator can see the ciphertext
bytes awaiting cleanup and the next scheduled expiry in `wbg status`.
`wbg media reclaim-expired-relay --consent` runs one batch of up to 32 expired
copies and reports how many ciphertext bytes it freed within the quota.
Older senders can read live copies
and need an update to upload new copies to a relay with finite retention.
Relay builds without deadline
support cannot serve copies stored with a deadline. Upload and repair responses
show the earliest deadline a confirming relay reported. Treat that time
as best-effort availability.

Updated relays keep up to 4,096 expiry notices for up to 24 hours after
expiry. Each notice contains a derived storage key and the expiry time.
The player can ask connected relays for an availability hint using the same
opaque handle as playback. A notice contains no ciphertext or content keys
and does not reserve ciphertext quota.

For a sent DM attachment or a received attachment kept offline, **Restore
relay copy** verifies the device's stored ciphertext and sends it to
connected relays under the same attachment handle. Headless operators can
run `wbg media restore-relay-copy MESSAGE_ID ATTACHMENT_INDEX --consent`
with the zero-based attachment index.

For a copy available only on a relay, choose two connected relays in the DM's
**Relay copy** control. **Copy between relays** verifies the complete file in
memory before sending it to the destination. The source keeps its copy.
For several selected DM attachments, the owner CLI can copy a batch between
the same connected relays and report each result.
[Headless handoff](MEDIA.md#copy-between-relays)

New uploads require updated senders and relays. Relays can still read
existing opaque-handle copies. Existing local copies still open. Re-upload
attachments whose only available copy used digest-addressed retrieval.
Older relay blocks still count toward the host's disk quota.

The Alpha transition is one bounded review of the exact candidate: account,
invite, DM, offline/restart, recovery, failure/cleanup, and the security
boundaries affected by that build. Keep a concise result, known limitations,
source commit, test environment, and the owner's admission decision. A test
count alone does not approve human use.

### Retry a DM from the terminal

On the host, list unconfirmed outgoing DMs across the unlocked vault.

```sh
wbg dm pending
```

For a Linux user service with a saved vault selection, use
`wbg --service-vault dm pending`.

The JSON shows the message ID, contact ID, creation time, receipt state and
any saved retry time and attempt count. A `null` retry means there is no
saved packet to resend. `accepted_by_carrier` means the recipient's receipt
is still pending. The output contains no message text or attachment keys.
Pass `next_before` to `wbg dm pending --before` to see older entries.

Use the same installed `wbg` command and vault options you used to unlock
the account. Set `WBG_CONTACT_ID` to the recipient's ID from `wbg contacts list`
and `WBG_DM_FILE` to a file containing the UTF-8 message. Generate a send ID
once for this message.

```sh
wbg_send_id=$(wbg dm new-send-id) &&
  printf 'Keep this send ID for retries: %s\n' "$wbg_send_id"
```

```sh
wbg dm send-once "${WBG_CONTACT_ID:?Set the recipient contact ID}" \
  "${wbg_send_id:?Generate or restore the send ID}" \
  < "${WBG_DM_FILE:?Set the path to the message file}"
```

If the response goes missing, repeat the second command with the same send
ID, recipient, and file contents. The daemon returns the saved message
if it already queued it. Generate a fresh ID for each intended message.
The `send-once` command prevents a duplicate on retry. It sets no viewing
limit or expiration time. The recipient can reread the message.

Use **Retry delivery** or `wbg dm retry MESSAGE_ID` when the message is already
visible and delivery is still unconfirmed.

## Beta: useful broader testing

Prioritize problems observed during Alpha. Select the smallest media and
community set people can actually use. Static images precede GIFs, uploaded
video, and link embeds. Channels and communities require membership, revocation,
history/retention, and consent behavior from the
[community decisions](DISCORD_COMMUNITY_BETA_PLAN.md). Calls and screen sharing
require protected media paths, explicit device/source consent, visible capture
state, and a reliable stop action. Discord migration, distributed storage,
contribution, and rewards remain later work unless the owner reprioritizes them.

When a cooperating native Space client receives a newer signed membership
update that excludes its account, it removes the managed channel history and
stored Space keys and rejects invitations from older epochs. Offline clients
apply the removal once they receive the update. Files already exported and
copies held by independent recipients remain outside the client's control.

The [media roadmap](ROADMAP.md#media-reuse-and-provider-contact) starts with
authorized attachment reuse. Later, acquire eligible media once and serve
authorized viewers from encrypted copies within scope. Keep provider-hosted
playback behind consent and apply the source's retention and redistribution rules.
The [GIF keyboard and encrypted cache](ROADMAP.md#gif-keyboard-and-encrypted-cache)
build on the existing offline picker.
[Embedded video and replay](ROADMAP.md#embedded-video-and-replay) add
inline playback and optional encrypted caching for replay.
[Synchronized video playback](ROADMAP.md#synchronized-video-playback) follows
ordinary video playback.

Run one Beta transition review for the chosen build and audience, recording the
same bounded source, environment, results, limitations, and owner decision.

## Production: reviewed release

Before public promotion, complete the independent security and operational
reviews required by the applicable release contracts. Review cryptography,
authorization, recovery, network paths, update execution, data deletion,
resource bounds, and installation. Promote `main` only after the owner accepts
the production candidate. A green CI job and an Alpha/Beta result do not grant
production authority.

## Development checks

Focused unit and integration tests accompany changed code, especially trust
boundaries. Run independent deterministic checks in parallel up to 80% of
available compute when they help. Timing-sensitive or disposable-VM workflows
run only for a specific defect or the Alpha/Beta/production transition. Tests
and evidence proposed beyond those uses need an explicit purpose and cost.
Routine output stays local; [TESTING.md](TESTING.md) lists the useful tools.
