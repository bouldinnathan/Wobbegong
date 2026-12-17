# Phase 0 user journeys

These journeys turn the product model in [`VISION.md`](VISION.md) into
observable end-to-end acceptance paths. They describe intended behavior and
failure states; they do not claim that a client or service exists.

## First private-alpha journeys — 2026-10-18

Use [PRIVATE_ALPHA_PLAN.md](PRIVATE_ALPHA_PLAN.md) for the active acceptance
checklists. A1 is two independent disposable guests creating pseudonymous
accounts, keeping local state encrypted, exchanging verified key-bound invites,
and sending/receiving authenticated encrypted text DMs. Queue, restart, ACK,
delete, refusal, cancellation and owned cleanup are part of the same joined test.

A2 adds a working encrypted backup and fresh-target restore before humans rely
on their accounts, per-tester/build permissions and a simple invite experience.
Account-key verification requires no real-world personal identity information.
Backup is a required future workflow, with any new cryptographic authority or
format subject to review under ADR 0012 before enablement.

Static images, GIFs, uploaded videos and link embeds follow in that order;
communities, calls and screen sharing remain later journeys. Storage advances
local/friends/untrusted with endpoint encryption before transfer and independent
provider permissions. Honest pending/received/read/replicated states each need
their own actual evidence; background work must preserve responsiveness.
The broader journeys below remain full-product requirements, not all prerequisites
to recording a narrower VM milestone or claims that its features already exist.

## Status vocabulary

- **Current:** evidence exists in the repository now.
- **Future:** required product behavior that has not been implemented.
- **Moratorium-gated:** design and valueless local simulation are allowed, but
  activation is prohibited until a later ADR explicitly lifts every applicable
  gate after independent review.

The current repository contains pre-alpha Rust policy/accounting state machines
and documentation. It has no end-user client, homeserver, E2EE integration,
network transport, native media path, importer, contributor daemon, wallet, or
market. Consequently, every user-visible journey below is **Future** unless a
step explicitly identifies narrower current evidence.

Promotable clients follow the fixed order in
[`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md): Linux desktop first, then a
no-Google GrapheneOS client, broader Android, and Apple platforms last. The
sole early later-platform exception is ADR 0004's manually invoked, one-shot,
aggregate-capped, disposable, nonblocking shared-boundary probe. It cannot
become recurring CI, retained product work, or make a later-platform journey
supported.

## Cross-journey interaction requirements

Every journey must work without color, animation, pointer precision, or
distributed-systems vocabulary being required. Keyboard and screen-reader
users receive the same actions, validation, progress, errors, security state,
and recovery choices. Focus order is stable; status changes use a polite live
announcement; destructive actions require a review screen and remain operable
at supported zoom, high contrast, reduced motion, and compact/cozy/touch
density.

Errors state what happened, what remains safe, whether retry is idempotent,
what data or recipients are affected, and the next action. A spinner never
hides an unbounded network, key, import, repair, migration, contribution, or
settlement operation. Security, confidentiality, route, durability, delivery,
and deletion state use text labels rather than a lock icon alone.

## Desktop interaction and notification contract

The future Linux reference client uses a calm, resizable desktop surface with a
narrow community switcher, room list, central conversation or live-call area,
collapsible member/context panel, and compact persistent voice tray showing
microphone, output, push-to-talk, encryption, relay, latency, and leave state.
Compact, cozy, and touch density, a command palette, searchable settings, and
equivalent keyboard and screen-reader routes are requirements. `Join`, `Talk`, `Message`,
`Share`, `Invite`, `Mute`, `Block`, `Report`, and `Leave` stay discoverable;
rare federation, cryptography, and administrator controls use progressive
disclosure without hiding the room's confidentiality mode, carrier path, or a
decrypting bot, import, published copy, recording, transcription, local index,
or recipient archive modifier.

Notification behavior is a user-owned rule, not a server guess. `Mute` must
state whether it suppresses sound, banners, unread counts, or all three. The
future client provides a priority inbox, mentions, per-thread rules, quiet
hours, digests, snooze, and keyword watches, with room/community inheritance and
an inspectable effective rule. A path that cannot preserve rich-notification
E2EE may use an available generic wake. If push or cold wake is unavailable,
the client uses an available local/foreground notification or digest, or shows
an explicit queued/manual-sync state; it must not leak native plaintext, promise
delivery, or silently discard the user's rule.

## 1. Invite and onboarding

**Goal:** A person joins a friend group, game community, or project without
learning federation terminology or accepting hidden privacy/resource choices.

**Future happy path**

1. The user opens a signed invitation from QR, file, link, or manually entered
   verified contact material. The client shows the inviting community,
   accountable provider/operator where applicable, room scope, expiry, one-use
   state, requested role, retention, and confidentiality mode before joining.
2. The user creates or recovers an identity, chooses a display alias, and sees
   that identity is portable and not owned by the homeserver or directory.
3. The user reviews notification defaults and one route preset: `Private
   relay`, mutually consented `Direct P2P`, `Anonymity network`, or explicitly
   warned `Resilient multipath`. No route exposes a peer IP without the required
   mutual approval, and an anonymity-only path never leaves its anonymity
   network without approval.
4. The client verifies the invitation/contact state, establishes an eligible
   route, joins the requested room, and displays `Restricted E2EE` or
   `Open-membership encrypted` plus any decrypting bot, recording, import, or
   published-copy modifier.
5. Contribution remains `Off`. A separate later screen may offer bounded roles
   without guilt, social reward, or effect on essential communication.
6. Privacy-safe templates for a friend group, game guild, and open-source
   project preview proposed rooms, roles, retention, integrations, and quiet
   notification defaults before applying them. A template never grants hidden
   authority or enables contribution, publishing, or a remote provider.

**Error and degraded paths**

- Malformed, expired, replayed, already-used, revoked, wrong-community, or
  unverifiable invitations fail before disclosing room history or route data.
- A short human code invokes a reviewed PAKE-assisted flow; it is never used
  directly as an encryption key. Low-entropy or rate-exhausted attempts stop
  with a safe retry/out-of-band verification path.
- If DNS, a directory, or project infrastructure is unavailable, QR/manual,
  cached verified contact, LAN, friend-introduction, or independently hosted
  routes remain eligible according to policy.
- If no capable permitted route is reachable, membership/content stays
  undisclosed and the UI says `waiting for a permitted route` rather than
  downgrading or claiming the join completed.
- Direct-route denial falls back only to another already permitted privacy
  class. Anonymity-only never silently probes clearnet or social accounts.

**Accessibility acceptance:** A keyboard-only and screen-reader participant
can inspect the inviter, confidentiality/route implications, errors, and join
decision without scanning a QR visually; the same invitation is available as
an accessible file/manual representation.

## 2. Identity creation, recovery, device add, and revocation

**Goal:** A person controls a portable identity while each device remains
separately generated, verifiable, and revocable.

**Future happy path**

1. Creation generates the portable root/recovery authority separately from a
   daily-use device key and stores private material in the platform's secure
   storage, with an explicitly explained encrypted fallback where required.
2. The user selects an offline recovery code, passphrase-encrypted backup,
   hardware security key, separately consented social/threshold recovery, or a
   recovery-free mode. The UI states exactly who or what can recover and what
   loss becomes irreversible.
3. Adding a device requires an authenticated QR/short-code pairing and a
   second-channel safety-code check. Both devices show key fingerprint,
   capabilities, creation time, and current room participation before approval.
4. Revocation fences the device, updates the signed device list, rotates
   affected room/session keys, stops future mailbox/push delivery, and shows
   which offline rooms/devices have not yet observed the change.
5. Recovery creates fresh device material and follows current recovery-state
   checkpoints and guardian admission; it does not copy one old private device
   file onto a new device.

**Error and degraded paths**

- A stale, forked, mismatched, replayed, or unverified device list fails closed
  and shows the last independently trusted state.
- Loss of every endpoint, valid recovery factor/bootstrap bundle, and required
  recovery threshold is honestly `recovery unavailable`; there is no hidden
  project lookup or master key.
- Guardian unavailability, expired challenge, insufficient threshold, factor
  revocation, policy-generation mismatch, or stale vault/catalog state names
  the failed component without enumerating guardian membership to an attacker.
- When secure hardware is absent, the fallback and its attack cost are shown;
  the client does not label ordinary storage hardware-backed.
- A revoked device that later reconnects receives no future content and cannot
  roll membership or key epochs back. Previously copied plaintext remains an
  explicit limitation.

**Accessibility acceptance:** Pairing, safety-code comparison, factor backup,
device list inspection, revocation, and recovery are fully keyboard/screen-
reader operable. Codes have copy/read-aloud-safe forms and never rely on color
or positional comparison alone.

## 3. DM and group messaging, offline delivery, and failover

**Goal:** Authorized users send one logical E2EE event across direct, relayed,
or store-and-forward paths without duplicate application or silent privacy
downgrade.

**Future happy path**

1. The sender opens a verified DM or group and confirms membership,
   confidentiality mode, device/key state, and current route privacy.
2. The endpoint authenticates/encrypts the semantic event, records it in the
   local event log, and acknowledges locally without waiting for a remote
   carrier.
3. A route planner chooses a mutually permitted capable path. Online peers may
   use direct or privacy relay paths; offline recipients use bounded encrypted
   mailbox envelopes addressed to fresh device route material.
4. Delivery state advances through `local`, `queued`, `carrier accepted`,
   `mailbox persisted`, `device acknowledged`, or `expired`. A carrier receipt
   is never displayed as recipient delivery.
5. If a reliable path fails, a compatible successor receives the same safe
   inner ciphertext under fresh path wrapping/padding and nonce space. The
   recipient authenticates/reassembles and applies the logical event once.

**Error and degraded paths**

- Offline or all-route failure leaves an encrypted bounded queue with expiry,
  cancel/retry controls, and the precise blocked route/policy state.
- An unknown sender can submit only a tiny receiver-authorized message request;
  it cannot attach a file, trigger repair/fanout, disclose routes, or create
  durable renewal before acceptance.
- Replay, mutation, truncation, cross-room fragments, stale route epochs, wrong
  devices, removed members, or capability exhaustion fail before application.
- A surviving IRC/ownCloud/mailbox route may preserve text/files while calls
  remain unavailable. The UI does not imply feature parity.
- A partition or incomplete backfill shows the exact room/membership epoch,
  retention window, and source scope for `partial` or `backfilling`; it never
  calls partial federation history globally complete.

**Current evidence:** `wobbegong-protocol` has bounded synthetic-ciphertext
envelopes and in-memory replay admission only. It does not encrypt, persist a
client event log, open a network route, or deliver a message.

**Accessibility acceptance:** Send state, failed recipients, retry/cancel,
message requests, membership changes, and confidentiality modifiers are
announced and navigable without relying on timeline position, animation, or
hover.

## 4. Voice, video, screen sharing, and degradation

**Goal:** A person can join a call with clear device, E2EE, route, recording,
and quality state while failures degrade honestly.

**Future happy path**

1. Preflight checks microphone/camera/screen permissions, devices, UDP/ICE,
   TURN credentials, SFU reachability, CGNAT/symmetric NAT, DNS/TLS, ports,
   codec/layer compatibility, and route privacy before joining.
2. The default group path uses a replaceable TURN/SFU and endpoint-applied
   SFrame; the SFU receives protected media and allowlisted routing metadata,
   not media keys. Mutually consented direct one-to-one media is optional.
3. The call surface persistently exposes mute/deafen, push-to-talk, devices,
   encryption/membership epoch, relay/direct path, latency/loss, recording/
   transcription, screen-share, and leave.
4. Bandwidth pressure drops video enhancement, then video quality, before
   protected speech/control. Late media frames expire rather than blocking the
   call.
5. A compatible warm path can reduce interruption, but path or SFU loss still
   performs reconnect, ICE negotiation, and call rekey before protected media
   resumes.

**Future gamer and session controls**

- On desktop, push-to-talk and mute/deafen shortcuts work while another
  application has focus where the platform grants a safe global-hook path. The
  client identifies focused-only, portal-mediated, conflicted, denied, and
  unsupported states; mobile uses visible platform-appropriate controls rather
  than claiming global hotkeys.
- Voice activation has an obvious threshold meter. Users can switch input and
  output quickly, set per-user volume and local mute, and disable noise
  suppression or automatic gain control. Music mode is an explicit profile.
  Priority speaker and commander/whisper equivalents are room-policy actions
  with visible source/destination state, never hidden moderation authority.
- Rich presence, party/join/spectate invitations, lobby/LFG, scheduled sessions,
  streamer mode, local game-block synchronization, party APIs, and spatial-audio
  hooks are individually opt-in and do not upload a process list by default.
- Steam Deck/controller navigation and hotkey-conflict diagnostics receive the
  same state and controls. An optional overlay is releasable only when it is
  permission-bounded, independently disabled, and avoids invasive process
  injection; core voice and messaging cannot depend on it.

**Error and degraded paths**

- Permission denial offers a keyboard-accessible settings/retry path and joins
  listen-only where policy/platform permits; it never loops prompts.
- A node behind CGNAT/symmetric NAT without reachable TURN/SFU/public tunnel
  reports why the affected direct/live path cannot work.
- When capacity supports audio but not video, the state says `audio only`; a
  store-and-forward route cannot be described as a live-call fallback.
- Anonymity routes that miss latency/UDP requirements remain unavailable or
  explicitly experimental; no clearnet downgrade occurs.
- Encoder/process crash, unsafe counter recovery, membership change, recorder
  addition, or screen-share transition allocates safe key/counter state and
  rekeys as required. Recording/transcription receives no frames before
  consent and rekey.
- Recipient-controlled OS/hardware recording cannot be prevented and remains
  visible in limitations.

**Accessibility acceptance:** Every call control has a stable accessible name,
state, shortcut-conflict diagnostic, and non-pointer operation. Captions and
transcripts are opt-in; visual quality/loss indicators have text equivalents.

## 4a. Community rooms, durable knowledge, and multimodal files

**Goal:** A community can use one understandable room model for conversation,
files, live calls, and durable project knowledge without hidden remote contact
or plaintext indexing.

**Future happy path**

1. An authorized owner creates a community from a reviewed template or from
   scratch, previews roles and their effective permissions, and creates rooms
   whose membership, retention, integrations, confidentiality mode, and
   exposure modifiers remain visible.
2. A room supports text, files, threads, and a live call. Programmer-facing
   composition renders CommonMark/GFM-style Markdown, fenced highlighted code
   with line numbers/copy actions, diffs, tables, task lists, spoilers, optional
   math, and safe links. Forum/Q&A rooms add tags, accepted answers, pins,
   bookmarks, canonical permalinks, duplicate suggestions, and an explicit
   `promote thread to article` action.
3. Wiki/docs pages keep revision history and remain visibly different from chat.
   Private decrypted content uses a local encrypted full-text index. Search of
   servers or federation is available only for separately consented published
   copies and labels partial results. Markdown/JSON export is local; static-site
   publishing creates a separately reviewed public copy.
4. The composer supports emoji, custom emoji, stickers, reactions, polls,
   PNG/JPEG and platform-verified WebP/AVIF images, GIF import/playback, voice
   notes, long audio, video clips, captions, and location only after per-event
   explicit consent. Arbitrary files and safely packaged directories use
   bounded resumable encrypted chunks and show the recipients, logical size,
   provider footprint, retention, and durability state before send.
5. A bounded local media pipeline validates magic bytes and MIME claims,
   sandboxes parsing, handles orientation, previews metadata removal, preserves
   alt text/content warnings, and offers a deliberate `send original` choice.
   Unsupported animation, codec, or container behavior has a labeled static or
   download fallback rather than silent conversion.
6. Meme and GIF creation works from local/user libraries without third-party
   contact. The offline editor supports crop/resize, multiple text/image layers,
   alt text, content warnings, a lossless original beside an optional optimized
   render, user-owned templates, and encrypted community packs. Any bundled pack
   must record compatible open licensing and required attribution.
7. A remote GIF, sticker, template, embed, preview, or publishing provider stays
   off until chosen. Before contact, the client discloses the operator,
   destination, query/URL or other fields, IP/account exposure, retention, and
   fallback. An E2EE room retains an encrypted copy instead of depending on a
   third-party URL as its only media copy.
8. A future CLI/TUI uses the same authorization and event contracts for login
   and device inspection, room messages, file transfer, moderation automation,
   server health, and integration development. It does not bypass consent,
   expose a broader token, or turn structured output into an authority claim.

**Error and degraded paths:** Role conflicts, last-owner races, unsafe links or
archives, path traversal, archive bombs, malformed media, active content,
resource/space ceilings, incompatible codecs, interrupted chunks, expired
capabilities, provider denial, and partial published search fail at their scoped
boundary. A retry is idempotent, an unsent original remains local, and a room
never contacts a fallback provider or uploads a plaintext preview silently.

**Accessibility acceptance:** Community/room navigation, role preview,
Markdown and diff alternatives, thread/wiki revision state, search scope,
polls, location consent, file progress, metadata review, meme layers, alt text,
content warnings, animation fallback, and publish disclosure are keyboard and
screen-reader operable. Reduced-motion and reduced-data modes never remove the
only understandable copy of content.

## 5. Import selected history

**Goal:** A user migrates selected official-source history into an encrypted
personal vault without granting ambient access or mislabeling authenticity and
completeness.

**Future happy path**

1. The user chooses an official export/archive, least-privilege API, IRC
   history, WebDAV source, or documented local client interface.
2. The client shows the account, rooms/folders, dates, item/media types,
   estimated requests/bytes/scratch, destination, recipients, known omissions,
   lifecycle duties, and purge behavior before reading.
3. A sandboxed local plaintext importer parses bounded staging/quarantine,
   normalizes records, adds source-scoped provenance/completeness, and sends
   them over authenticated local IPC to the endpoint core.
4. The endpoint encrypts each selected item into the personal import vault.
   Copying it to a room is a distinct disclosure with source-recipient and
   provider-policy checks.
5. Success, cancellation, authorization loss, parse failure, and crash resume
   bounded cleanup and produce an audit summary.

**Error and degraded paths:** Unsafe archives/media, resource ceilings,
missing/unsupported fields, partial exports, token expiry, provider throttling,
attachment failure, author ambiguity, delete/update conflicts, and purge
failure remain different states. External labels never become verified
Wobbegong identities automatically. The UI uses `Imported · original security
unknown/platform-readable` unless stronger evidence exists and never calls a
one-account export a complete conversation.

**Accessibility acceptance:** Source scope, omissions, plaintext warning,
progress, item failures, destination disclosure, cancellation, and purge
results are available as structured screen-reader/keyboard views, not only a
visual progress graph. See [`IMPORTS.md`](IMPORTS.md).

## 6. Report, appeal, export, delete, and migrate

**Goal:** A person can seek safety/redress and leave or move without a content
backdoor or impossible erasure promise.

**Future report and appeal path**

1. The user selects the exact decrypted item and bounded context to disclose,
   sees the recipient/operator, retention, evidence fields, reporter-identity
   treatment, and consequences, then consents.
2. The report receives a case ID, policy/rule version, status/SLA, assigned
   authority, automation involvement, and affected scope. Immediate containment
   is narrow and promptly reviewed.
3. A decision gives a reason, evidence-access limits, appeal route, and export
   access during suspension. Appeal is assigned independently where policy
   requires and records reversal/remediation.

**Future portability/deletion path**

1. Export previews the selected identity/device declarations, relationships,
   rooms, preferences, moderation lists, messages the user may export,
   provenance, and encrypted attachments in a versioned package.
2. Migration verifies the destination provider and policy, copies authorized
   state, checks completeness, then publishes root-signed redirects without
   making the old provider identity owner.
3. Deletion separates `delete for me`, room-authorized retraction, stop
   renewal, local ciphertext/key deletion, provider GC request, and account/
   provider migration. It displays `local deleted`, `remote requested`,
   `remote acknowledged`, `expiry pending`, `preserved`, or `remote unknown`.

**Error and degraded paths:** Reporting works under bounded protected capacity
and does not require capacity tokens. Raw report count never triggers an
irreversible ban. Defederation does not erase local history. Migration remains
partial if a peer/provider cannot supply authorized state. Preservation holds
are visible and scope-bounded. A remote acknowledgement is not proof of
physical erasure, and recipients/screenshots/backups may retain plaintext.

**Accessibility acceptance:** Evidence selection, privacy preview, case
status, appeal, export review, migration comparison, and destructive deletion
scope are fully operable and understandable with keyboard and screen reader.

## 7. Self-host a small community

**Goal:** A friend can deploy and recover a small independent community without
a mandatory project service.

**Future happy path**

1. The operator starts a one-command Docker/Podman Compose or equally open
   deployment and follows guided setup for domain/QR-only mode, TLS, optional
   mail/push, encrypted blob storage, federation posture, retention, backups,
   relay/media, quotas, updates, and response contacts.
2. Preflight identifies public reachability, CGNAT/symmetric NAT, DNS/TLS,
   ports, TURN/SFU, storage reserve, resource/cost forecast, and unsupported
   features before admitting users.
3. The operator chooses open/allow/grey/deny federation, creates an invitation,
   and verifies a client without relying on a project directory, relay,
   mailbox, telemetry, license, or activation server.
4. Health views expose queues, backups, migrations, carrier status, media
   quality, capacity, and exact degraded states without plaintext, keys,
   filenames, stable cross-route IDs, or imported content.
5. Update uses signed artifacts and expand/contract migration preflight. Backup
   restore verifies encrypted database/ciphertext/config/signing state while
   excluding endpoint content keys and detecting split-brain/duplicate restore.

**Error and degraded paths:** Invalid TLS/DNS, port collision, absent TURN,
insufficient disk, failed backup verification, incompatible migration, queue
overload, federation amplification, provider loss, or partial outage stops the
affected admission and names manual recovery. Existing local history/export
and protected communication remain available where their dependencies survive.

**Accessibility acceptance:** Setup, preflight, health, backup/restore,
upgrade, incident, and shutdown/drain workflows have CLI-readable structured
output and accessible web controls; graphs have tables/text and never encode
severity only by color.

## 8. Opt into contribution, pause, and clean drain

**Goal:** A user knowingly offers bounded excess resources and can stop without
hidden work or an unsupported penalty.

**Future happy path**

1. Contribution starts `Off`. The user selects one role such as `Community
   helper`, `Bandwidth helper`, `Matched storage`, `Desktop contributor`,
   `Always-on host`, `Relay/media operator`, or separately gated `Batch compute
   contributor`.
2. Before consent, the UI shows disk/reserve, daily/lifetime ingress/egress,
   sustained upload, connections/fanout, CPU/GPU/RAM/VRAM, power, schedule,
   metering/roaming, thermal, workload data/privacy, jurisdiction, accepted
   lease/job consequences, and exact pause/drain deadline.
3. One aggregate installation policy reserves resources across every role,
   protects foreground/control/audio floors, and never broadens after join,
   update, or restart.
4. The local-only dashboard distinguishes advertised, assigned, reserved,
   verified, reachable, diversity-discounted useful, consumed, repair-reserved,
   scratch/checkpoint, audit, expiry, and debt/grace state.
5. `Pause` rejects new work immediately and cancels or application-checkpoints
   active donated operations within the published deadline. `Drain` refuses new
   leases/jobs, completes or policy-authorized-migrates eligible obligations,
   closes evidence, and avoids an unsupported slash.

**Error and degraded paths:** Foreground load, metering/roaming, battery,
thermal, power, free-space, quota, reachability, or verification failure derates
or stops work without raising limits. A false offer/heartbeat/benchmark earns
nothing. After pause, any remaining socket, transfer, reservation, serve,
repair, cache, media edge, process, GPU allocation, scratch credential, or
background job is an explicit failure. The user can still retrieve/export
local data and see consequences of already accepted obligations.

**Current evidence:** Resource, relay, work, and mobile-policy Rust state
machines model subsets of admission/accounting. There is no contributor daemon,
OS observation, packet/storage service, process sandbox, aggregate share
controller, or pause/drain implementation.

**Accessibility acceptance:** Consent implications, live use, stop deadline,
pause/drain progress, failures, and residual obligations have a text table and
screen-reader announcements; the compact indicator opens the same controls as
the visual dashboard.

## 9. Strict 1:1 storage, deficit, and recovery

**Goal:** A user receives no more native personal durable provider-byte-time
than the same credential has already supplied and proven in a compatible
quality class.

**Future happy path**

1. Before upload/renewal/repair expansion, the client shows logical bytes,
   padded/encoded/replicated provider footprint, audit/repair headroom,
   retention, storage class, minimum/fixed-cost charges, verified earned match,
   locked/reserved/slashed/debt units, and shortfall.
2. Admission atomically reserves only already vested same-credential provider-
   byte-time in the same class. A future accepted ADR and reviewed policy may
   allow a stronger class to fund an explicitly weaker class; until then every
   cross-class use fails.
3. Placement proceeds only while provider reservations, diversity, fresh
   audit/reconstruction, repair reserve, and fixed-operation quotas pass. Until
   then the object remains `local only` or uses an explicitly selected self-
   funded external store.
4. Successful independently assigned, audited, retrievable provider-byte-time
   vests once. Offers, empty/sparse bytes, self-storage, duplicate identities,
   posts, transfers, sponsor value, bandwidth, compute, or bearer tokens vest
   none.

**Deficit and recovery path:** A conclusive conflict-filtered audit failure
withholds the interval, applies one bounded accounting slash/holdback, starts
repair, and may create capped same-class debt. A deficit blocks new storage and
renewal while preserving a visible grace for retrieval/export and already
funded leases where feasible. The user cures it with fresh valid same-
credential evidence or selects migration/nonrenewal. Clean drain is not a
failure. Slashing never deletes identity, local data, or unrelated resources
and never pays an accuser bounty.

**Error paths:** Ambiguous network/auditor failure freezes vesting and may start
safety repair without punitive finality. Insufficient match, class mismatch,
stale evidence, repair-reserve pressure, overbooking uncertainty, fixed-cost
quota, or placement diversity failure gives an itemized shortfall and safe
alternative; no aggregate balance hides the failing class.

**Current evidence:** `wobbegong-storage-match` models in-memory class-specific
matching, reservations, verified evidence, bounded slash records, and appeal
decisions through injected verifiers. It is not durably coordinated with a
storage network and supplies no user workflow.

**Accessibility acceptance:** The cost/shortfall equation, class, deficit,
grace deadline, evidence freshness, repair state, appeal, and alternatives are
available as structured text and not only stacked bars or color.

## 10. Future banked-service bid and reservation

**Status: Moratorium-gated.** The crypto-economic moratorium forbids a live
token, wallet, reward, auction, validator market, economic slash, bridge, cash
path, or public market. The workload-safety moratorium separately forbids
external anonymous jobs, arbitrary/requester-supplied code, private AI work,
and training/fine-tuning. Current accounting crates are valueless M0 fixtures.

**Future journey after explicit gate-lifting ADRs**

1. A person explicitly joins a named capacity federation and reviews its one
   immutable common supply, mandatory-shielded wallet, service tax, verifier/
   validator duties, fault assumptions, metadata, backup, default/exit rules,
   liquidity limitations, and kill switch. Messaging remains independent.
2. The participant offers a resource under a strict class/SLO and physical
   capacity limit. Only independently assigned and service-specifically
   verified useful delivery can settle one compensation lineage into the
   shielded balance; idle capacity, self-created demand, or duplicated evidence
   earns nothing.
3. Weeks or months later, the user requests a different resource and sees
   quantity/class, compatibility, locality/privacy, proof policy, deadline,
   indicative price, fees/tax, maximum spend, provider availability, and
   disclosure before submitting a private quote/bid.
4. A spot request may queue, require a fresh quote, partly fill, expire, or
   reject. The UI never says the token stored hardware, has fixed purchasing
   power, or guarantees an immediate supercomputer.
5. A hard reservation proceeds only with a purpose-bound common-token escrow,
   compatible provider resource-vector lock, sufficient headroom, and provider
   bond through the full service/evidence/appeal/settlement horizon. Exactly one
   terminal outcome settles, refunds, compensates, returns, or expires each
   lineage once.

**Error and recovery paths:** Provider shortage, price movement, thin-market
privacy, verifier disagreement, bid decryption failure, quorum/anchor loss,
member default, wallet restore, stale/double spend, or ambiguous output produces
the documented queue/refund/freeze/locked-liability state. It never mints
replacement value, spends personal `MATCH`, exposes a transparent fallback, or
blocks identity/messages/export. Lost wallet value is not promised replacement.

**Accessibility acceptance:** The bid/reservation review explains resource
units, maximum spend, taxes, recipients/verifiers who may see task data,
availability uncertainty, privacy cohort, deadline, partial-fill behavior,
escrow/bond state, and every terminal outcome in linear text suitable for a
screen reader and keyboard confirmation.

## Phase 0 journey evidence

For each future journey, Phase 0 must record participant profile/sample size,
platform/build, assistive technology, route/deployment, task success, critical
errors, help requests, median and p95 completion time, privacy/security
misunderstandings, and recovery from every named failure. Passing thresholds
for moderated usability are set only after a baseline; no usability baseline
has been measured.

Journey tests cannot silently skip blocked, slow, denied, offline, expired,
revoked, partial, or assistive-technology cases. A journey is not complete
until the same declared build passes its protocol/security, platform, and
performance gates in [`PERFORMANCE_BUDGETS.md`](PERFORMANCE_BUDGETS.md).
