# Roadmap

The source of truth for the complete product remains
[`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md). This file records what
the executable repository has actually reached. Passing a unit-test milestone
is not a production-security claim.

## Current delivery order

Start with the [everyday messaging plan](PROJECT_PLAN.md). Run
`./watch_coverage --list DAILY` for the first ten checks and
`./watch_coverage` for progress. Keep using the working private text path
while fixing the first issue that interrupts an actual conversation.

1. **Talk to one friend on Linux.** Launch the installed client, open a
   vault and connect to one trusted router on a LAN or VPN. A host alone
   uses TCP 19410. An explicit port takes precedence, including saved
   port-8080 configurations. Verify the fingerprint once. Exchange invitations and
   encrypted messages, then check offline delivery, restart and recovery.
   Keep browser access on loopback. This works with one router and no upstream.
2. **Prepare the next patch.** Use `--list RELEASE` for the proposed v0.1.2
   scope. Address durability, quotas, session isolation, verification, call
   safety and visible usability problems. Check the affected upgrade path
   and get owner approval before publishing.
3. **Develop networking and GrapheneOS together.** Once private text works,
   use the same router for the physical phone trial. Continue discovery,
   trusted introductions and [adaptive routing](PROJECT_PLAN.md#round-4--adaptive-routing-redundancy-and-automatic-failover).
   Keep one-router networks usable. With two shared routers, either should
   handle delivery independently. As the mesh grows, prefer separate
   two-router paths and preserve each user's privacy minimum. Follow the
   work with `./watch-coverage --list ADAPTIVE`. Public routing needs its
   own exposure and abuse review.
4. **Expand from real use.** Improve calls and playback, then node management,
   distributed storage, communities, Discord migration and integrations.
   Keep Beta and production decisions separate from optional long-term work.
   The [tracker guide](PROJECT_TRACKER.md) explains the available views.

### Existing Alpha milestones

The easy-install work uses signed prebuilt packages, a suggested account name,
and a separately selected Linux router service. The router can start before
account creation and reconnect to an approved pinned relay after boot. The
next router milestone is independently verified forwarding and optional
ownership enrollment that credits the original contribution history once.
Windows requires native release qualification, and paid rewards follow the
separate [cooperative capacity plan](COOPERATIVE_CAPACITY.md#beneficiaries-and-community-treasuries).

The [Alpha plan](PRIVATE_ALPHA_PLAN.md) and
[progress board](project-tasks.v1.json) record the original scope and decisions
on accounts, verified invitations, encrypted DMs, recovery and packaging.
The older [ADR 0018](adrs/0018-private-alpha-milestones-and-test-scope.md)
describes the original checkpoint sequence and verification scope.

Storage has a separate local/friends/untrusted-host progression with endpoint
encryption before transfer. UI responsiveness, modular themes, modest idle cost
and honest acknowledgement states apply throughout. Current Linux guest targets
are Debian, Ubuntu, Arch and Manjaro; exact tested contexts remain explicit.

The historical M0 and subsequent full-program milestones below keep their
meaning; resource-accounting, economics and compute do not become prerequisites
for the first usable DM build. No private-alpha milestone or promotion gate is
completed merely by this plan update. Production/review and platform-order
requirements remain in force, with public licensing deferred under ADR 0017.

The [private Alpha review](ALPHA_TRANSITION_REVIEW.md) closed for its
specific candidate. The independent production review remains open.
Recovery follows the device-to-device ceremony onto a fresh target as
specified in the private Alpha plan. No portable offline backup format or
password recovery authority is approved by that milestone.

The native revocation outbox keeps exact notices across restarts until a
verified device receipt clears them. The Wayland recovery window can review
the signed list of active devices and revoke a selected device after
confirmation. The desktop and headless tools can queue encrypted notices
for explicitly configured private paths. An opt-in Linux user timer can
deliver them after the recovery window closes, and the authenticated launcher
can run the sender for its unlocked selected slot. The experimental private
QUIC path exchanged bounded opaque submissions between disposable
Ubuntu and Manjaro guests and rejected a same-authority certificate that
failed the exact pin. The experimental recovery command uses this path to send
a staged revocation and verify the recipient's application receipt. Scheduled
delivery on a configured path preserves the next eligible time and bounded
retry budget across restart. A standing receiver accepts successive exchanges
from its configured peer on one private socket. Ubuntu and Manjaro verified
automatic failover among configured paths for the same verified contact
device. Network discovery and public network admission remain open.

## Active gates

Two independent moratoria apply to every milestone. The crypto-economic gate
permits specifications, formal models, synthetic valueless fixtures, and
reviewed-library experiments, but prohibits a live token, wallet, reward,
auction, validator federation, bridge, or value-bearing/public market. The
workload-safety gate permits only local synthetic and narrow reviewed fixed-
runner fixtures; it prohibits external anonymous job intake, arbitrary or
requester-supplied code, private AI work, and training/fine-tuning. Lifting one
does not lift the other. A later ADR must explicitly name each activated
capability and its completed review gates.

## Current local communication slice

An isolated local-first client now provides a runnable community/room/DM shell,
bounded plaintext JSON persistence, local message composition, replies,
threads, reactions, read/unread state, member presence, search, responsive
navigation, accessibility contracts, and explicit local-only security labels.
Its Python runtime, local store, loopback server, and bundled web surface now
have Linux, macOS, and Windows portability contracts and configured CI smoke
jobs. That narrow source/runtime portability does not create a native
later-platform project or change the platform promotion order below. It is
useful product-shape evidence, but it does not move M2 to complete. This
plaintext client has no secure identity/storage, E2EE, peer or homeserver route,
offline ciphertext queue, encrypted attachment transport or signed release.
The separate secure foundations described below are not integrated into it. See
[`clients/wobbegong-local`](../clients/wobbegong-local/).

The source-tree headless path adds a process-lifetime single-instance lease and
private same-user loopback descriptor. Its optional updater checks an explicit
GitHub repository, requires a newer stable immutable release and one exact
uploaded digest-bearing ZIP, and stages only bounded opaque bytes. There is no
LAN discovery, archive extraction, updater execution, or activation path; the
local messages remain plaintext and remote messaging remains disabled.

`wobbegong-messaging-core` now provides a separate transport-neutral,
sealed-envelope orchestration boundary with opaque expiring routes, bounded
delivery state, qualified carrier capabilities, carrier-local progress, and
honest cancellation limits for online, store-forward, and physical-handoff
profiles. Unavailable attempts are retryable under one local operation ID;
uncertain submit/cancel outcomes are fenced for reconciliation; terminal
ciphertext accounting can be reclaimed without identifier reuse. It does not
move M2 to complete: production remote submission remains hard-disabled.
Separate endpoint, canonical wire, encrypted repository, route, replay/ACK and
file-carrier components now exist under evidence features. Their ordinary
client/core/transport integration and required review remain incomplete;
component tests do not authorize a production path. The orchestration boundary
has no dependency edge from the local plaintext client.

The separate `wobbegong-contributor-control` crate is intentionally scheduled
after that communication slice. It models explicit opt-in caps and
pause/drain/stop controls only. `wobbegong-contributor-service` adds a separate
one-shot CLI and bounded local journal for that model, with fresh-consent
watermarks, compare-and-swap transitions, torn-tail recovery, and an emergency
stop reserve. Messaging has no dependency, route, or state edge to either
crate. They run no workload, expose no network intake, and do not lift either
moratorium.

## Platform delivery sequence

Support claims follow this order:

1. a working, installable, device-tested Linux desktop reference client;
2. a signed GrapheneOS client whose normal operation requires no Google
   services;
3. broader Android distribution and OEM/device support without weakening the
   GrapheneOS/no-Google path;
4. Apple support, including iOS and macOS native integration and distribution.

Windows can reuse the desktop core in a post-Apple packaging milestone unless a
superseding ADR reschedules it. Once private Linux messaging works, use the
[internal Android test build](../clients/wobbegong-android/README.md) as
the starting point for the [GrapheneOS trial](adrs/0019-early-grapheneos-trial.md).
The other early exception is a manually invoked, one-shot,
predeclared aggregate-time-boxed, disposable, and nonblocking shared-core/
binding compile probe or one minimal lifecycle call needed to test a concrete
common-boundary risk. An unrun or exhausted probe is `unknown`, cannot block the
current gate or become recurring CI, and is never support evidence. The detailed
exit gates are in [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md).

The scheduling decision and its consequences are recorded in
[`ADR 0004`](adrs/0004-platform-delivery-order.md).

## M0 — cooperative-capacity accounting kernel

**Status:** active pre-alpha vertical slice.

Scope:

- ciphertext-only carrier boundary and bounded replay admission;
- crash-safe installation-wide physical resource reservations with explicit
  create/existing recovery, an authenticated exact-tip recovery mode, and
  protected frame lengths;
- verified one-for-one personal storage matching;
- a deterministic fixed-supply federation-recycling kernel with
  coordinator-visible positions, injected verification boundaries, and a
  bounded versioned recovery journal;
- measured participatory relay supply and delivery settlement with complete
  successor-snapshot recovery and an externally authenticated exact-tip mode;
- independently funded, fixed-runner useful-work validation with versioned
  command recovery and crash-ambiguous assignment intents;
- legacy valueless M0 canonical note clearing, purpose-bound nullifiers, and
  external-finality gates, superseded as a production bearer-note path by ADR
  0003;
- legacy valueless M0 typed asset/liability/backing conservation, jobs,
  reservations and bonds, superseded as a future market design by ADR 0003;
- legacy valueless M0 permit-bound mint-share orchestration and an opaque
  crash-safe transition journal boundary;
- a bounded, versioned Work/Relay receipt-to-legacy-economics command that
  re-verifies the complete recovered source receipt, enforces a reviewed typed
  resource/operator mapping, durably binds one stable producer-source nullifier
  to one projection, and owns classified outer intent/apply/rebuild ordering.
  Raw producer outcomes remain blocked. A concrete production producer-store
  policy, full producer/physical/economics coordinator, and independently
  anchored complete-state transition are still pending.
- an executable platform-neutral mobile contribution/delivery policy. The
  internal Android app build does not implement this policy or establish a
  supported device profile. Firebase requires an observed same-app-profile
  dependency, and new tasks preflight conservative storage and session-egress
  maxima.

The retained uniform-random fixed-supply policy oracle has a standalone M0
accounting kernel. It initializes an independent genesis pool per resource
class; retains pseudonymous revocable positions; performs pool-first rewards,
uniform unlocked-unit selection from externally supplied authenticated random
words, ceiling-tax transfers, shared one-use compensation sources, and one-use
locks/releases with authenticated terminal-epoch expiry; and enforces
reclamation-epoch/per-reward and retained-state limits. The kernel requires
fail-closed `VerificationHooks`, including a pure successor-state gate that
validates each caller-supplied root against the fully staged transition. Its
local `RecyclingJournal` now pins genesis, syncs bounded canonical commands,
rebuilds through those same gates, accepts an authenticated expected tip, and
recovers only an incomplete final frame. It does not provide a real beacon,
BFT/anchor integration, a cross-subsystem coordinator daemon, a fair durable
reward queue, wallet, or private revocable accumulator/MPC. It remains a
coordinator-visible model fixture. ADR 0003's common shielded token, auction,
and validator-tax design is the future target and has no live implementation
under the active crypto-economic moratorium.

The relay and work state machines now have exclusive local durable owners.
`RelayPoolStore` reconstructs complete bounded successor snapshots, validates
aggregate overlaps, and separates local-unanchored from externally verified-tip
recovery. `WorkCoordinatorStore` replays canonical typed commands and preserves
a prepared assignment in a mandatory permanent slot across indeterminate
external source consumption. Both rebuild reservations, terminal outcomes,
replay sets, and authenticated time/authority-epoch watermarks before
returning. Their receipts remain provisional and cannot cross into value
without the implemented durable source claim and outer economics intent plus
the still-missing concrete producer-store recovery policy, full subsystem
coordination, and external full-state finality. Durable installation-root
delegation by itself is insufficient.

Exit criteria:

- all workspace tests, formatting and strict lints pass;
- retries, collisions, overbooking, replay, purpose confusion, weak-class
  upgrades, self-funded work and provisional-finality paths fail closed;
- every durable mutation has a versioned replay/rebuild path, recovers after a
  torn final write, and rejects corruption outside that narrowly recoverable
  case;
- documentation labels missing cryptography, networking, consensus, sandboxing
  and independent review without ambiguity.

## M1 — Phase 0 feasibility and adversarial fixtures

**Status:** incomplete, with documentation, foundation implementation and scoped
native/component evidence. ADRs 0005–0010 remain proposed; ADRs 0011–0016 are
accepted decisions, not evidence that their exit criteria have passed.
An experimental `ClientCoreApi`, strict anonymous-
pipe standard-I/O host, canonical framework-neutral v1 lifecycle and isolated
v2 room-browsing and v3 fixed composer/attachment-metadata fixtures, GTK4
synthetic control, native C++/Qt Quick pre-probe, and internal-only staging
fixture now exercise one local Linux boundary headlessly/offscreen. The Qt path
is not CXX-Qt or a serious candidate; its single-flight worker is asynchronous,
but cancellation is a nontransactional whole-session abort. Staging is not a
package. A frozen candidate-neutral scope contract now defines the complete
comparison slice, while the read-only readiness preflight reports zero ready
serious candidates and the source-evidence inventory retains unresolved
distribution authority. The checked Phase-0 ledger therefore still records
zero aggregate passes.
Those synthetic desktop comparisons do not select a framework or establish an
installable reference client, benchmark or platform support. Separate
[secure-text schemas and vectors](schemas/secure-v1/README.md), experimental
client command/response contracts, encrypted repository/custody implementations
and native GTK campaigns now exist. Their scope and failures are recorded in
[TESTING.md](TESTING.md) and the live graph. Complete encrypted product,
accessibility, physical-device, supported packaging and independent-review exit
criteria remain unaccepted. The 2026-10-22 local preflight reports zero ready
serious candidates; that sandbox observation does not erase native guest evidence.

Dependencies:

- use the Linux desktop client/FFI spike as the decision-driving platform
  experiment; the current v3-capable GTK4 control and bounded Qt/QML pre-probe are only
  early comparison evidence and cannot select the product framework or pass the
  Linux gate. Complete the predeclared common measurement harness and the
  required materially different serious candidates or record reproducible hard-
  gate eliminations. The sole early later-platform probe is limited to the
  manually invoked one-shot shared-boundary compile/minimal-lifecycle exception
  above, remains nonblocking portability research, and cannot implement or
  promote GrapheneOS, broader Android, or Apple ahead of the recorded order;
- complete integration and independent assessment of the selected endpoint
  cryptography; separately select and test permissioned replicated-state-machine,
  threshold, wallet, QUIC/WebRTC, media-E2EE and zero-knowledge libraries under
  their applicable gates; research any revocable anonymous-slot/forced-selection
  construction proposed for future private recycling;
- client-platform, secure-storage, background-media and accessibility spikes;
- malicious provider, verifier, clearing member, carrier and workload fixtures;
- deterministic churn, Sybil, correlated-failure, mass-redemption and stale
  restore simulations;
- a common fixed-supply model checker covering shielded spends, escrows, bonds,
  tax splits, validator/verifier pools, one-use service compensation, market
  settlement, empty-pool queues, crash recovery, and mass redemption; retain a
  separate oracle model for uniform selection by unlocked unit, beneficiary
  inclusion, bounded locks, caps, and randomness withholding/rerolls;
- private posted-quote and sealed-bid market analysis covering correctness,
  front-running, withholding, thin-market disclosure, collusion, proof costs,
  and denial of service;
- formal schemas, test vectors, fuzz targets and an independent threat-model
  review.

Exit criteria are the complete Phase 0 gates in the master plan. In particular,
no capacity federation or remote compute is enabled merely because the local
state machines run. The maintained
[`PHASE0_GATE_MATRIX.md`](PHASE0_GATE_MATRIX.md) maps each gate to current
evidence, blockers, and the Linux-only critical path.

## M2 — secure communications vertical slice

**Status:** not accepted. Component implementation and A1/A2 work are in progress;
the broader M2 encrypted communication, media and platform exit remains open.

Build replaceable clients and homeservers around reviewed endpoint
cryptography: portable identities, device lifecycle, restricted E2EE DMs and
small groups, offline sync, attachments, direct and relayed paths, storage
repair, matched-storage UX, relay failover, and an E2EE voice room.

Linux remains the reference client. Start private GrapheneOS messaging
alongside networking under [ADR 0019](adrs/0019-early-grapheneos-trial.md).
Broader Android follows the no-Google GrapheneOS gate, then Apple follows
broader Android. The bounded M1 probe cannot advance a platform gate.

Dependencies: every relevant M1 security and platform gate. Cooperative
capacity remains optional and cannot block protected communication.

## M3 — experience, communities and cooperative services

**Status:** in development. Local GIF search and same-DM reuse, uploaded
video replay, and searchable personal Discord channel archives are available
on the development branches. Milestone acceptance remains open.

Direct messages support [encrypted voice notes](MEDIA.md#voice-notes) with
local recording and review before attaching. In Linux v0.1.8,
[Voice call](../clients/wobbegong-secure/README.md#voice-calls-in-dms)
starts a one-to-one call from the DM header. The compact call bar keeps
the conversation visible and puts device and sharing options under **More**.
Browser calls include [hold-to-talk](MEDIA.md#audio-behavior) for pointer
and focused keyboard input. Releasing the control stops microphone capture.
Joined callers can choose microphone and speaker devices exposed by the
browser. Output switching depends on browser support.
In a joined verified DM call, both participants can independently share
their [cameras](MEDIA.md#video-and-screen-sharing) using low-rate protected
frames. Native camera integration and the reviewed media transport remain
release work.

During browser screen capture, **Stop screen sharing** stays visible while
the call deck is closed or a dialog is open. It shows the capture type when
available, picture size, and screen audio state. Pictures retain their source
proportions. **Cancel screen request** is
available while the browser is still choosing a screen. If permission
arrives after cancellation, Wobbegong stops the returned tracks.
Viewers clear the last image when the stop arrives, the event stream or last
peer disconnects, or incoming frames time out. The enlarged preview closes
and pending image decodes are discarded. Frames that precede a stop or leave
cannot reopen the preview.
Switching away from the viewer tab clears its preview. A visible tab can
show the next incoming picture from an active share.
The main picture and up to two additional shares clear independently.
Presenters can choose Standard or Economy picture quality. Each share
requires fresh consent for optional browser tab sound. The microphone
and tab sound share one voice channel. This tab pauses message alerts
and chimes during selection and capture, then restores the previous setting.
Screen frames use a two-second dispatch window with up to four routes sending
at once. The sender stops capture immediately and gets a notice if the daemon
could not submit the stop to every intended recipient. Viewers still clear
an idle picture after four seconds.
After reopening the vault, rejoin the call to resume sending frames to peers
who stayed in the room. The vault reserves outbound frame sequences so the
receiver can accept new pictures and stop signals in order.

Complete media, screen sharing, gamer/programmer workflows, rooms, moderation,
federation controls, storage/mailbox/cache/repair services, carrier adapters,
imports and operational dashboards. Add only capabilities that pass their
policy and security gates.

In a native Space, open **Search** and choose **Search this Space** to find
saved messages by text or sender name across its channels. Results name their
channel and open the matching message or thread. Use **Search this channel**
to narrow the search to the open channel. The encrypted local vault returns
up to 32 matches per page from history already saved on this device. The
daemon checks local membership before scanning and again before returning a
page.

### Media reuse and provider contact

Start with uploads and same-conversation reuse of authorized encrypted
attachments. A recipient can reference a GIF already shared in their DM
without uploading it again. Opening received media can use a session-only
preview or opt in to keeping newly fetched ciphertext locally for offline use.
Images, GIFs, and audio preview from local copies. Opening a relay copy
requires an explicit action. **Check relay copies** asks connected relays
about an attachment without fetching it. Small files already opened for the
session can be kept offline using verified ciphertext still in the bounded
memory cache. **Keep offline** can also replace a damaged copy after verifying
the complete attachment obtained from available sources. A repair reuses the
quota charged to the existing copy.

**Share to another DM** sends a freshly encrypted file to a different contact
after permission is confirmed. It uses a verified existing local or relay
copy of the attachment. [Attachment sharing workflow](MEDIA.md#reusable-encrypted-attachments)

Next, support one-time ingest from sources that permit copying and
redistribution. An authorized user opts in to acquisition and can then re-share
the encrypted object with eligible recipients without contacting the source for
each view. Show whether the content is available locally, from opted-in peers,
or unavailable. Treat direct access, best-effort caching, and separately funded
durability as distinct service promises.

Choose **Images** in a DM to find saved PNG, JPEG, and WebP attachments by
filename. Reuse the attachment in its original conversation or confirm
permission to make a new encrypted copy for another DM. **Available offline
only** restricts the picker to local copies. Open a preview in the picker from
this device or from an opted-in relay. **Keep offline** can save the opened
image using verified bytes from its session cache. For new Commons PNG and JPEG
results, search Wikimedia or Openverse explicitly, or paste a Commons file
page link. Openverse results are independently checked against current
Wikimedia metadata.
Before acquiring a selected revision, Wobbegong looks for its saved copy.
The attachment retains its source and reuse label. [Image limits and reuse workflow](MEDIA.md#images-in-direct-messages)

Use provider links or consent-gated official playback where retention or
redistribution is unavailable. Follow the provider-specific limits and shared
object rules in the [media integration design](../MASTER_BUILD_PROMPT.md#13-youtube-and-media-provider-integration).
This work follows the usable text Alpha. Discord migration, public relays, and
durable peer storage retain their own acceptance work.

Image and GIF drafts accept alt text for screen reader users. Descriptions
are encrypted with the DM or Space message. Reusing an image lets the sender
edit the description for the new message.

### GIF keyboard and encrypted cache

Expand the message composer's offline GIF picker into a searchable GIF
keyboard. Browse, preview, and select GIFs with keyboard controls or touch.
Search the bundled library and authorized local copies first so repeat
searches and previews work offline. With reduced motion enabled on the
device, bundled results, saved previews, and opened GIF attachments start
as still frames. Saved previews and opened attachments can play and stop
animation on demand.

The DM picker searches GIF filenames in the current conversation's saved
history, including older messages. Results from that DM can reuse the existing
encrypted attachment reference. Users can also preview complete local copies
from other DMs and add a freshly encrypted copy to the current draft after
confirming permission to share. An optional filter includes saved references
from other DMs whose bytes may still be on a connected relay. The search is
local. **Preview from relay** opens a verified copy for this session.
The preview stays open while more saved results load or a copy is saved offline.
Confirm reuse to stage a new encrypted attachment. Both actions use the
saved attachment and connected relays without contacting the original provider.

**Keep offline** in the picker saves an eligible GIF from its existing
message attachment within the vault's media quota. Saved GIFs can preview
locally and be reused in authorized conversations.
**Available offline only** limits the picker to bundled GIFs and verified
copies on this device.
[GIF storage and reuse](MEDIA.md#gifs-and-commons-media)

As more providers are added, label their results, offer an explicit search
action, and apply each provider's caching and retention rules.

In a DM, type a query and choose **Search Wikimedia Commons**. The search
sends the query and a request from your device to Wikimedia. Results show
GIFs marked CC0 or public domain and link to the source page. **More Wikimedia
results** fetches another page on request, including when the current page
contains no eligible GIFs. Choosing a result
first looks for that exact revision in the current DM's saved history. A match
stages its existing encrypted reference without contacting Wikimedia again.
When the match is in another DM, confirm permission to make a fresh encrypted
copy. The picker looks for saved bytes on this device and can try connected
relays when you include relay candidates. If a saved copy fails, checking
Wikimedia again is a separate action.
For a new acquisition, the daemon checks the advertised revision and reuse
metadata again, validates the GIF within size and frame limits, then stores an
encrypted attachment. If it has verified local bytes from another conversation
or draft, it reuses them after confirming the current metadata.
If the local bytes are missing, an existing attachment can supply them through
connected relays. The app verifies the revision before adding a new copy.
The attachment retains the source page, license and available creator label.
[Commons reuse guidance](https://commons.wikimedia.org/wiki/Commons:Reuse)

**Search Openverse** offers a second way to discover GIFs. The picker
checks its Wikimedia file IDs against current Wikimedia metadata before
offering a result. Selecting a result first looks for the saved revision
and uses the same license, acquisition, and encrypted reuse rules.

You can also paste a Commons GIF file page link in a DM. Choose **Check
Commons GIF**, then **Attach selected version** for an eligible file. If the same
file page already appears on an attachment in that DM, **Reuse from this DM**
finds it in saved history, including messages outside the loaded timeline.
It stages the existing reference without uploading a duplicate or contacting
Commons. Checking the current revision is a separate action. The same reuse
path applies to eligible Commons WebM links.

Pasted Commons file pages also look for saved attachments from
another DM. With permission, the composer can stage a new encrypted copy
from the device or try connected relays using the original DM's attachment
access. Both paths use the saved revision and its attribution without a
request to Commons. Availability depends on whether a copy still exists.

### Embedded video and replay

Uploaded video attachments open on request. Viewers can open a file for the
session or keep a verified encrypted copy for offline replay. Development
builds support byte ranges for WebM, MP4, Ogg, MOV, M4V and MKV originals.
The player requests parts as needed. The daemon authenticates each encrypted
chunk before sending it to the player. The daemon keeps up to 8 MiB of recently
fetched ciphertext in memory for seeks and reuse until the vault locks.
**Keep offline** reuses those bytes and verifies the complete attachment before
storing it within the disk quota. If a video stalls, **Retry stream** uses the
same range route. **Fetch full file** requests the complete attachment.
Once the complete file opens, playback switches to the verified
browser copy at the current position. The file remains playable for the session
if the offline save exceeds the quota. Codec support depends on the browser.

Choose **Save as you watch** on a DM video card or in the player to collect
the authenticated parts fetched during range playback. This uses one in-memory
staging copy per unlocked vault, up to 64 MiB of ciphertext. It also uses parts
already in the session cache and the verified bytes from **Fetch full file**.
Once every part arrives, Wobbegong checks the
complete digest and writes the encrypted offline copy atomically within the
disk quota. Use **Keep offline**
to fetch any parts missing from the stage. If the stage is complete but
storage is full, free space and choose **Retry saving offline** to save directly
from the encrypted stage while playback continues. The stage stays in the unlocked
session until saving finishes, you cancel, you start saving a different video,
or the vault locks.

The browser's **Automatically save DM videos as I watch** preference starts
the same encrypted save when a DM attachment begins range playback. An
automatic save preserves the stage of any other video already saving.
[Automatic saving and quota](MEDIA.md#encrypted-media-storage)

To reclaim media quota, open **Vault → Manage local copies**. The list shows
verified copies and damaged managed copies from saved conversations, largest
first on each page. **Remove local copy** is also available on an opened attachment.
Removal frees encrypted blocks on this device for every message using that
file. A file already opened from a complete copy can still play for the
session. Later playback can use an available relay copy. The database can
reuse the freed pages within the existing quota. With the daemon stopped,
`wbg media compact` can return unused database file space to the system.

**Review unused copies** in the same view previews reclaimable attachment
bytes before removal. Removing a new attachment from a draft makes that
unused copy reviewable without locking the vault. The app preserves referenced
copies, current drafts, relay replicas, and history data. Cleanup covers
copies with a recorded attachment role, including damaged copies. Headless
operators can save DM attachments for offline use, list local copies, and
reclaim space through `wbg media` with the same unlocked-vault controls.
[Storage controls](MEDIA.md#encrypted-media-storage)

Paste a Wikimedia Commons WebM file page link in a DM and choose
**Check Commons video** to check its size and reuse label. The composer
offers to reuse an attachment from that file page already in the DM before
contacting Commons. Choose **Download and attach** to save a new eligible
revision as an encrypted attachment. Import
accepts files marked CC0 or public domain, up to 16 MiB and three minutes.
Each side can be up to 1920 pixels, with at most 2,073,600 pixels per frame.
Recipients can play or keep the video through Wobbegong while an encrypted
copy is available.
[Commons reuse guidance](https://commons.wikimedia.org/wiki/Commons:Reuse)

The DM composer's **Video** picker finds [supported videos](MEDIA.md#video-transfer-and-playback) by
filename across DMs. **Available offline only** limits results to copies on
this device. Add an uploaded or Commons video directly to the draft. Reuse
the original reference within the same DM. After confirming permission,
make a fresh encrypted copy from this device or an opted-in relay for a
different DM. Copying a saved upload makes no request to a media provider.
**Play saved video** streams encrypted copies from disk through the local
player. **Play from relay** is a separate action for opted-in relay results.
**Save as you watch** and **Keep offline** save those clips within the media
quota for local replay. A completed stage can retry saving after space is freed.
Explicit Wikimedia searches and **More Wikimedia results** find new eligible
files. Selecting a provider result checks for the exact saved revision before
acquisition.
After sharing, recipients can play an available encrypted copy or save it
for offline playback. [Search and reuse steps](MEDIA.md#gifs-and-commons-media)

Extend inline playback to other eligible links. When the source permits
retention and the viewer chooses to keep a copy, verify and save the video
data fetched during playback in the encrypted media cache. Reuse cached data
for playback, seeking, and replay. A complete local copy can play offline.

YouTube links open a local disclosure with a separate **Open in browser**
action. A directly connected desktop browser can load the official player
on an isolated loopback origin after explicit consent and a successful
eligibility check. An operator supplies the Data API key. Restricted or
unknown videos keep the external link option.
[Setup and playback privacy](MEDIA.md#hosted-media-provider-adapters)

The attachment player shows whether the available bytes on this device are
saved offline, complete for the session, partially cached, or missing.
The local status reads indexes without requesting the video. When the device
has an incomplete or missing copy, **Check relay copies** asks connected relays
for their reported availability. It distinguishes complete, incomplete,
expired, missing, and unchecked copies without retrieving any video bytes.
Playback can retrieve missing data from authorized relay copies when available.
Ask before making another request to the original provider. Apply the local
storage quota and the source's retention limits. Where caching is unavailable,
offer a link or consent-gated playback through the provider's official player.

### Synchronized video playback

Let people in an authorized conversation watch the same video together.
After opting in, viewers follow shared play, pause, and seek controls. A
viewer who joins late or reconnects can catch up to the current position.

For an uploaded video in a direct message, both people open the attachment and
choose **Watch together**. One selects **Share my playback** and the other
selects **Follow contact**. A follower can also choose **Follow shared video**
in the DM header after a contact starts sharing. It opens the exact attachment
from saved history and requests a fresh playback position. If a request goes
unanswered, the follower retries twice and then offers **Sync now**. A changed
relay or reconnected event
stream requests a fresh position while following. If the event stream drops,
the follower pauses and keeps the player open for the next host update.
While sharing, the client sends periodic playback snapshots to correct drift
and recover missed controls. A slow send keeps only the latest pending update.
For an uploaded attachment, snapshots include the host's playback speed when
it differs from normal. A follower uses that speed to catch up. Older
snapshots without a speed use 1×. While the host buffers or seeks, followers
hold at the reported position until playback resumes.
After about 24 seconds without an update, the follower pauses and tries one
resync round. A later update or **Sync now** can restore following on the
open video.
Closing the player or choosing **Stop syncing** ends participation. Each player
uses its already opened copy. Short-lived signals travel through the encrypted
DM session and are checked against the same message and attachment.

For a YouTube link in a DM or Space channel, choose **Watch Together** on
the message. Each viewer chooses whether to load the [official player](MEDIA.md#hosted-media-provider-adapters).
The sender hosts and other viewers follow. Wobbegong synchronizes playback
state and timing for that video. Each viewer gets their own stream from YouTube.
[Hosted watch party instructions](MEDIA.md#watch-parties)

### Discord-style dataset imports

The personal viewer saves selected, authorized DiscordChatExporter-compatible
server channels into the encrypted vault. Select several JSON files or a ZIP
containing them. The browser groups split exports by server and channel and
skips private chats. Choose one channel to preview and confirm consent before
saving. Headless users can list channels in a ZIP or extracted JSON files with
`wbg archives inspect` and import by server and channel ID.
Overlapping files retain distinct versions under the same message. Each save
reports new messages, additional versions, and messages already saved.
Choose **Search saved channels**
to match text and author labels across saved channels, including earlier
observed versions. Filters can narrow searches by saved channel, author label,
attachment filename, Discord server message link or ID, the sent date written
in the export, and latest observed version. Results open
the matching message and its retained versions. Search runs on the device
with the unlocked vault. File-supplied
dates, labels, and references are shown with source uncertainty.
Older results are available in pages of up to 50 matches with the same filters.
Selected excerpts can be copied as JSON for local tools. Each excerpt carries
the source message and observation IDs so the saved version can be reopened.
From a match, **Show nearby messages** brings in the closest saved entries
from that channel and keeps the matched version selected. The owner CLI's
`--context` option exposes the same bounded read to local tools.
Saved replies can open their referenced messages from the vault, and saved
public threads can open their saved parent channels without contacting Discord.

The archive viewer also accepts an official Discord Data Package ZIP.
Choose a server channel to preview the package owner's sent messages and
attachment references. Saving that channel requires a separate consent
step. The ZIP stays in the browser. The viewer sends only the selected
transcript and its channel metadata to the local daemon. The owner CLI can
inspect the ZIP and import one explicitly selected server channel or read an
extracted channel folder. Private chats and account or
activity files are outside the import. A channel can contain up to 20,000
messages and 16 MiB of transcript data.
[Discord Data Package](https://support.discord.com/hc/en-us/articles/360004957991-Your-Discord-Data-Package)

With a server channel open, **Add Discrub ZIP or JSON pages** previews a
matching page group from a Discrub ZIP or selected extracted pages. Saving
with consent keeps text, dates, attribution labels, and supplied references.
A selection containing a different channel is rejected. In the owner CLI,
`wbg archives inspect-discrub` lists page groups in a ZIP.
`wbg archives import-discrub` appends the selected group or extracted JSON
pages to an explicitly selected saved channel.
The desktop browser and internal Android client can export the full saved
channel and its retained versions as readable JSON. Android locks while the
user chooses a destination and reads the archive after unlock and confirmation.
Export uses the local vault without contacting Discord. The archive picker
can reopen that JSON in another unlocked vault after fresh retention consent.
It preserves earlier versions and references, and keeps the destination's
current version when merging with an existing personal archive. The browser
and CLI report archive capacity and can remove a selected local channel to
reclaim its allowance.
[Import steps and limits](IMPORTS.md#current-implementation-boundary)

Extend the same preview and save flow to additional authorized Discord and
other chat-tool formats that preserve channel and message identity.

Retain channel structure, timestamps, permitted attribution, message text,
reply and thread relationships, and available attachment references. Keep
the imported history encrypted and searchable across restarts. Match source,
channel, and message identifiers on re-import and apply relevant deletion
state. Discord DMs and private group chats are excluded. Sharing imported
history requires explicit authorization. Follow the
[community and Discord plan](DISCORD_COMMUNITY_BETA_PLAN.md).

## M4 — open ecosystem and experimental resource federation

**Status:** not started.

Stabilize APIs, schemas, SDKs and sandboxed extensions. During the crypto-economic moratorium,
exercise only disconnected valueless simulations. After a later ADR explicitly
lifts each applicable gate, pilot the optional resource market as a separate,
kill-switchable test federation using reviewed BFT, anchors, a mandatory-
shielded fixed-supply token, service escrows/taxes, and private quotes. Only
then evaluate sealed-bid batches for best-effort spot storage, bandwidth, and
narrow deterministic compute.

One common token lets a participant earn with storage and later bid for compute
or bandwidth. Resource/SLO classes remain strict contract and physical-lock
dimensions, while prices float. Genesis places the complete supply in the
recycling/public-service pool with no founder, member, or validator premine,
sale, airdrop, or idle-capacity allocation. Provider net payment and bounded validator,
verifier, insurance, and recycle shares move from requester escrow after a
service-specific proof passes. Validator weight is independent of token wealth;
there is no proof-of-work, inflationary block reward, idle-capacity emission, or
reward for redundant validation.

The first shielded profile uses commitments, confidential values, nullifiers,
zero-knowledge conservation, scoped disclosures, and mature permissioned
finality. It queues an empty-pool system reward. Private uniform reclamation
stays disabled until a revocable anonymous-slot or equivalent construction has
two implementations, test vectors, independent audits, and measured wallet/
state scalability. The position-visible M0 kernel is never the privacy fallback.

The active moratoria also keep live tokens, wallets, validators, auctions,
bridges, cash redemption, exchange listings, token voting, arbitrary code, AI
training/fine-tuning, and public economic claims disabled. Strict personal 1:1
storage matching remains nontransferable and outside the market. See
[`FEDERATION_CLEARING.md`](FEDERATION_CLEARING.md).

## M5 — hardening and release

**Status:** not started.

Independent security review and remediation, fuzz/property/load/chaos suites,
large cooperative simulations, reproducible builds, signed artifacts, verified
updates and backup restoration, accessibility audits, privacy/legal operations
review and public limitations.

No component receives a production-security, anonymity, durability,
availability, conservation or rollback-resistance badge before its named
failure tests and independent review pass.

## Principal risks

| Risk | Required control |
| --- | --- |
| Double-spend or stale restore | One-use position/source IDs and expected-state CAS in the recycling kernel; full nullifiers where bearer notes remain; durable quorum checkpoints and independent latest-state anchors before deployment |
| Deleted root or clean-prefix rollback | Separate create-only from recovery-only APIs; authenticate exact recovery tips before value-bearing reuse; freeze on missing/latest-state uncertainty; require externally anchored epoch rollover rather than local truncation |
| Carrier replay or capability-budget burn | Side-effect-free claim authentication, replay/quota preflight before idempotent commit, retained ambiguous claims, and durable accepted/pending rebuild or a fenced path epoch |
| Backdated or retired-authority proof | Canonical operation-bound time evidence plus a durable component-wise time/authority-epoch fence; only retained exact retries bypass fresh verification |
| Prototype accounting path mistaken for the target token | Label recycling, mint and economics crates as valueless model fixtures; the moratorium blocks live wallets, validators, auctions and external value |
| Fake contribution or circular demand | Independently funded assignments, conflict-filtered verification and no reward for offers or self-created work |
| Fixed-supply drift or double compensation | Common-supply conservation across balances, pools, escrows and bonds; one-use service receipts; and mutually exclusive direct payment versus system reward |
| Biased or rerolled future reclamation | Keep it out of the first shielded profile; the valueless oracle commits source/amount/beneficiary/candidate root/sequence before randomness, consumes one source/seed, and samples without replacement by eligible unlocked unit |
| Future reclamation shelter through identities or locks | Require a reviewed private live-set construction; include the beneficiary's prior unlocked units, ignore account/note count, exempt only authenticated bounded real-service obligations, and reject self/indefinite renewal |
| Empty public-service pool or reclamation churn | Queue in the first shielded profile; any later private reclamation has a signed epoch cap, never touches locked units, and never changes the common supply |
| Custom circuit or shielded-supply failure | No production circuit under the moratorium; canonical vectors, two implementations, formal conservation, independent cryptographic audits and measured proving/wallet costs before activation |
| Public bid or thin-market privacy leak | Threshold-encrypted, batched bids with minimal public commitments, explicit small-cohort warnings, and no claim that ZK hides provider/job/network metadata |
| Relay becomes an open proxy or abuse amplifier | Reservation-scoped ciphertext lanes only; destination/port policy, hop/amplification budgets, DDoS/spam rate limits, egress attribution, user kill switch, and complaint/incident handling before deployment |
| Ciphertext storage hides abuse or fake durability | Bounded retention/deletion, independent possession plus timed retrieval/repair evidence, challenge anti-grinding/collusion controls, quarantine and appeal; never claim that the provider can inspect plaintext |
| Validator capture or paid spam | Community/failure-domain BFT membership independent of token wealth; capped epoch tax rewards, bonded duties, conflict exclusion, bid admission fees/quotas and no per-replay reward |
| Physical oversubscription | One installation root ledger with overlap-aware typed reservations and admission closed until initial and every restart reconciliation |
| Retained-state exhaustion | Pinned count/byte/work ceilings checked before expensive hooks or mutation, exact retry at capacity, no tombstone eviction, and future anchor-proven compaction |
| Insolvent future claims | Best-effort spot semantics; exact compatible capacity plus funding and provider bond for hard reservations |
| Sybil capacity or quorum inflation | Exact-ID deduplication now; authoritative installation/link binding plus simultaneous bottleneck/correlation measurement before any independence claim; effective operator/failure-domain buckets, never raw account count |
| Hostile compute or poisoned output | Fixed reviewed runners, narrow data policies, atomic per-job CPU/GPU/RAM/disk/egress reservations, network/file/device isolation, independent output checks, kill switches and an independently reviewed sandbox; arbitrary code and AI training remain disabled |
| One federation exhausts another | Per-process and per-federation count/byte/CPU quotas, staged bounded recovery parsing, admission backpressure, and process isolation for mutually untrusted federations |
| Metadata or plaintext leakage | Ciphertext-only carrier boundary, role-local commitments and separate endpoint/runtime secret stores |
| Operator capture | Fault-bounded community/failure-domain permissioned quorum, independent anchors, bonded duties, rotation/recovery, token-independent weight, and no transparent production fallback |
| Feature coupling | Messaging remains independent of capacity, recycling, legacy mint/clearing, wallet and contributor availability |
