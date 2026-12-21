# Import architecture and policy

This is the maintained specification for bringing user-authorized history and
media into Wobbegong. User-requested migration and separately authorized
continuous connectors are distinct modes. Neither is proof that the source
data was confidential, complete, authentic, or owned by the claimed author.
Neither grants a general transport bridge. Provider-specific research is recorded in
[`TRANSPORT_AND_IMPORT_MATRIX.md`](../TRANSPORT_AND_IMPORT_MATRIX.md) and must
be revalidated against current APIs, export formats, terms, scopes, quotas,
and deletion rules before an importer is enabled.

## Later Discord community migration

Read the [confirmed community policy](DISCORD_COMMUNITY_BETA_PLAN.md) before
designing, implementing or reviewing Discord imports, shared history, access,
witnesses or retention. DBETA is the canonical work group; STEP-22 keeps the
broader importer program. Discord cloning/migration is later than the first
native A1/A2 alpha/beta. When enabled, a one-time archive alone does not satisfy
the ongoing shared-copy goal. A permitted ordinary-member continuous source
has not yet been demonstrated.

Contributors select server channels before transmission; Discord DMs, private
group chats and unrelated account-package details are excluded. Initial imports
cover text, replies, permitted attribution/timestamps and source media URLs.
Permanent media downloads remain later; a URL does not guarantee availability.

Each viewer proves their own current source eligibility, independently of
who supplies data or how history is corroborated. Bans revoke all channel
history, including informed-client caches and archives. Valid observation-time
testimony is distinct from an ordinary moderation ban; replicas do not add
witnesses. Edited, source-removed, not-captured and disputed states must remain
distinct rather than turning honest snapshot differences into fraud.

The community policy governs affirmative rule agreement, default-off ban
preservation, archive access, de-listing, attribution removal, author/privacy
requests and participating-copy/restore cleanup. Retained redacted text is a
derived/unattributed record, not verified original authorship. The public-figure
erasure exception remains deferred. Native private-DM rules are not changed by
an imported community's settings.

Incoming collection never grants permission to send another author's messages.
Use the author's own authorized sending capability or **Open in Discord to
reply**. These requirements do not enable an unavailable API, scraping,
consumer-token automation, plaintext carrier data or bypass of source,
encryption and admission rules.

## Current implementation boundary

Saved Discord channels form a private archive in your local vault. Shared migration and
ongoing synchronization with Discord are unavailable. To update your local
history, select and save another authorized export.

The secure client can open a user-supplied DiscordChatExporter-compatible
server channel JSON file from **Search → Open Discord export**. It requires a
nonzero server ID and an allowed channel type (text, announcement, or public
thread). It rejects DM and private-thread files. It shows the file's claimed
author, timestamp and text as plain text, and searches text and author locally.
Select several exported JSON files at once or put them into one ZIP. Wobbegong
lists the supported server channels and groups split parts by their server
and channel IDs. Private chats and unsupported files are omitted from the
picker. Choose a channel to preview and confirm once to save it. Changing
channels requires fresh consent. The browser inspects the files locally.
Only the chosen channel's parts go to the local daemon.
The batch can contain up to 64 JSON files totaling up to 64 MiB. Each channel
can contain up to 16 MiB and 20,000 messages. Open Wobbegong channel exports
individually.
Identical versions appear once. If the files contain distinct versions of the
same message, expand **Earlier observed versions** in the preview to inspect
them. Saving keeps each distinct version, up to the existing 16-version limit.
Versions are added in file selection order or ZIP directory order. The last
distinct version added becomes the displayed version. [DiscordChatExporter partitioning](https://github.com/Tyrrrz/DiscordChatExporter/blob/prime/.docs/Using-the-GUI.md)

An official Discord Data Package ZIP lets you choose a server channel to
preview the package owner's messages. To add Discrub messages, first open the
matching channel from a package, channel JSON file, or saved vault archive.
Use **Add Discrub ZIP or JSON pages**. For a ZIP, choose the page group that
matches the open channel. The viewer lists groups from the ZIP directory and
reads only the selected pages in the browser. Extracted JSON pages also work.
Every message must carry the open channel's ID and any supplied server ID
must match. A selection can contain up to 64 pages, 16 MiB, and 20,000
messages. Select overlapping pages together to review repeated rows and
distinct versions in page order. Adding pages replaces any unsaved preview.
Save the first preview separately if you want to retain both. Each save
requires fresh consent. The vault keeps edit times, reply references, and
HTTPS attachment references when present. The ZIP and embedded media stay
outside the vault. [Discrub ZIP page layout](https://github.com/pratherbytecraft/discrub/blob/90fa3c8474e4597e1396736752665926b32be9df/src/services/exportService.ts#L474-L522)

Preview shows the selected server, channel, observed dates and message count.
For source exports, it also counts input rows, earlier versions and repeated
rows. A repeated row has the same message ID and normalized content. The
preview compares the selected files only. The saved result also accounts for
messages already in the vault and local erasure exclusions.
Confirm you are authorized to retain the export, then choose **Save to vault**.
The personal archive stores text, claimed author labels, timestamps, parent
channel information, and supplied message and HTTPS attachment references in
SQLCipher. The client displays attachment references as text. Each newly
observed version records the file digest, observation time and a signature
from the local vault identity. The signature represents the local observation.
Source authorship, dates, completeness and original security remain unverified.

**Comparing versions in development builds.** A source edit time is a claim
in the export. It can explain a change from an undated original or another
edit. Different texts at the same edit time, two texts with no edit time,
or conflicting texts with an invalid date remain unresolved. A change of
nickname alone produces no text conflict. Import order cannot establish
when Discord edits happened or which text is correct. Repeated imports
and storage replicas add no independent witnesses.

Re-imports merge by server, channel and message ID. Distinct observed versions
stay under the same message. After each save, the viewer shows the number of
new messages, additional versions, and selected messages already saved. A
message with an explicit server or channel ID must match the selected channel.
Absence from a partial export means coverage is unknown.

**After an interruption**, select the same channel and files in the same order
and confirm again. Wobbegong rereads the files and checks local erasures.
Every 512 new observations it saves signing progress in the encrypted vault.
No partial channel appears in search. One checkpoint holds up to 1,920,000
bytes of signatures and digests, with a selection digest and time. It
contains no transcript or file paths. A matching retry within 24 hours
reuses this work and reports the number of resumed observations. A changed
selection starts over. A successful save, channel removal or message erasure
clears the checkpoint. Expired progress is discarded on opening the vault
or starting the next import.

**Source removal reported** means the file explicitly marked that message.
Wobbegong recognizes the optional extension `"wobbegongSourceRemoved": true`
on a server channel JSON message and `"source_removed": true` on a Wobbegong
snapshot entry. These are unverified reports supplied by the file's creator.
There is no live Discord deletion feed. Older exports leave the report in
place. The archive keeps previously observed text and the report together
until you erase the message or remove the channel. Local message erasure
prevents reimport even when another file includes the original text.

Choose **Search saved channels** to find terms in message text or author labels
across the saved vault. Under **Saved archive search filters**, **Exact phrase
in message** finds adjacent text in the same order. **Exclude terms from
message** skips versions containing any of the space-separated terms. Both
ignore capitalization and apply to message text. For example, search for the
exact phrase `reef survey` and exclude `draft cancelled` to skip versions
containing either excluded term. Each matching version must pass all active
filters. You can also select a channel, enter part of an author label, or set
an inclusive sent-date range.
The range uses the calendar day written in the exported timestamp. Entries
without a valid calendar date are skipped when a date filter is active.
**Latest observed version only** checks the last distinct version saved for
each message. Leave the text field blank to search by author, channel, or
date alone. **Open message** loads the selected message and its saved versions.
When an earlier version matched, it appears first. Choose **Show nearby
messages** to read up to five saved messages on each side. The selected
version stays focused. Nearby messages show their latest saved versions.
Use **Show only this message** to return to the match, or **Show full channel**
to load the rest of the channel.
Results appear newest first, up to 50 at a time. Choose **Older matches** to
continue with the same filters or **Newest matches** to return to the start.
Locking the vault cancels an in-progress search. If your saved channels change
while a search is running, run it again for results from the updated archive.

To use matches in a local search or language-model tool, mark the excerpts
you want on the current page and choose **Copy selected excerpts as JSON**.
The JSON includes the displayed text, source server, channel and message IDs,
and the matching observation ID. Author labels and dates come from the
archive. Use the IDs with `wbg archives open-message` to reopen the cited
version. Copying uses the system clipboard, outside the encrypted vault.

To find a file mentioned in an archive, enter part of its name in
**Attachment filename**. Results show the matching name from the saved
message version. To find a specific message, paste its server link from
Discord's **Copy Message Link** action or its numeric ID into **Discord server
message link or ID**. These filters work with the other search fields and
search your saved vault on the device. [Discord's message-link instructions](https://support.discord.com/hc/en-us/articles/206346498-Where-can-I-find-my-User-Server-Message-ID)

Choose **Open referenced message** to follow a supplied reply reference in a
saved archive. It opens the referenced message from the unlocked vault,
including when a search filter has hidden it. A saved public thread can open
its saved parent with **Open saved parent channel**. **Show full channel**
returns from a focused message to that channel's message list. Missing
destinations stay unavailable. Following a reference makes no request to
Discord.

Development builds keep saved names and parent links when a later channel
export omits them. If parts give different parent IDs, inspect each export
separately. An import that changes a saved thread's parent is refused.
An ordinary channel can move to a new category.

Development builds flag missing reply targets only when they can check
the full local channel. Search results and nearby messages cover a subset
and cannot establish a gap. A missing target never establishes deletion.

In development builds, expand **Reply in Discord** on a saved message.
Previews and messages with reported removals have no reply action.
Opening the controls checks that exact message against the current
local archive. If another paired browser saves an updated copy of the
channel, reopen it or repeat your search. A reported removal disables
the link even if the earlier text remains in the vault. Wobbegong
cannot verify current Discord access from an export.
**Open in Discord to reply** opens
`https://discord.com/channels/<server>/<channel>/<message>` in a new tab.
Discord sees those IDs and your connection. **Copy Discord link** also
works in the Android test client, where external navigation is disabled.
Use your own Discord account with current permission to read and post
there. Only Discord can check that permission. Wobbegong sends no
message text and has no posting connector. Copying a link can expose
its IDs to other devices if clipboard sync is enabled.

In a desktop browser, open a saved channel and choose **Export saved channel**
→ **Download channel JSON**. The download includes the entire saved channel
even when the view is filtered. It contains the latest and earlier observed
message contents, channel and message IDs, source labels and supplied
references. The readable file uses the `wobbegong.discord-channel` format,
version 1. It stays outside vault encryption and remains on disk if you remove
the saved channel.

To move a saved channel to another vault, select its Wobbegong channel export
on its own in the **Discord channel archive** picker. Preview the channel and
confirm that you are authorized to retain it before saving. The destination
keeps the imported messages, earlier versions, and references. If it already
has a version of a message, its current version stays visible and distinct
imported versions are added to its history. The destination records fresh local
observations of the submitted archive contents. The JSON contains channel
history and carries no account or vault recovery data.

In the Android test app, choose **Save channel JSON in Android** under
**Export saved channel**. Choose a destination, unlock Wobbegong again,
then reopen the saved channel and repeat the export action to confirm
**Save JSON**. The app reads the archive after confirmation. Android may
leave an empty file if you discard the export.

**Clear view** clears the preview, filters, and decrypted results from browser
memory. **Remove saved channel** removes that channel's saved versions from the
local vault. Open browser views of the removed channel clear, and a saved
search can be run again for updated results. Exported JSON files remain on disk
until you remove them separately.

For a single message, open **Erase saved message** on its row, then choose
**Erase all saved versions**. Wobbegong removes that message and its observed
versions from this vault, its searches, and new exports. Later imports in the
same vault skip that source message even if you remove and reimport the whole
channel. Existing exported files retain any copies they already held.
If the browser's event stream disconnects, reopen the saved channel or
rerun the search to load the current archive.

The vault allows 32 channels and 64 MiB of
serialized archive data, with 24 MiB and 20,000 distinct messages per saved
channel and up to 16 observed versions per message. The saved-channel picker
shows the archive bytes and channel slots in use. If storage is full, remove
a saved channel and retry the import. Live source access, shared
imports and additional formats remain later work. [Format research](../TRANSPORT_AND_IMPORT_MATRIX.md)

An integrated local language-model search remains later work. Keep results
traceable to the archive text and keep message content inside the local viewer
by default.

### Manage saved archives from a terminal

Unlock the vault, then run `wbg` with the same vault selection as the running
desktop or headless app. These commands list the saved server channels and
their combined storage usage, and search their history through the local daemon.

```sh
wbg archives list
printf '%s\n' '{"exact_phrase":"reef survey","exclude_terms":"draft cancelled"}' |
  wbg archives search
```

The JSON search accepts `query`, `exact_phrase`, `exclude_terms`, `author`,
`attachment_name`, `message_ref`, `sent_from`, `sent_through`, `latest_only`,
and `channel` with `guild_id` and `channel_id`. Pass the returned `next_cursor`
as `before` in the next search with the same filters. IDs are strings. Each
hit identifies the saved message and its matching observation.

To erase one message and all its saved versions, use the three source IDs
from a search result.

```sh
wbg archives erase-message GUILD_ID CHANNEL_ID MESSAGE_ID --consent
```

Use `wbg archives open-message GUILD_ID CHANNEL_ID MESSAGE_ID --observation-id ID`
with the IDs returned by a search. It opens one message with its retained
versions and identifies which earlier version matched. Add `--context 5`
for up to five saved messages on either side in the same channel. The option
accepts zero through ten messages per side. The JSON keeps the selected
message and observation IDs under `focused_message` and orders the entries by
source message ID. Search and message opening make no request to Discord.
The commands return readable JSON to the local caller for use with a local
search or language-model tool.

Use the server and channel IDs returned by `wbg archives list` to export
one complete saved channel with its earlier observed versions.

```sh
wbg archives export GUILD_ID CHANNEL_ID --output channel.json
```

The command writes a new readable JSON file in the same format as browser
and Android exports. It refuses to replace an existing file. On Unix the
file is private to the current user. Keep it in a directory you trust
because the export is outside vault encryption.

To remove a saved channel and reclaim its archive allowance, use the IDs from
`wbg archives list`. The command reports whether it removed a saved channel.
The source export and any JSON exports keep their own copies on disk.

```sh
wbg archives remove GUILD_ID CHANNEL_ID --consent
```

Review the file and confirm you are authorized to retain it before importing
into an unlocked vault. For a Linux user service configured with a selected
vault, add `--service-vault` after `wbg`.

```sh
wbg archives import channel.json --consent
wbg archives import part-one.json part-two.json --consent
```

Pass a Wobbegong channel snapshot on its own, or pass one or more
DiscordChatExporter JSON parts from the same server channel. The terminal
reports counts and preserves the file order for split exports.

For a mixed selection of extracted DiscordChatExporter JSON files, list the
source channels first. Inspection works with the daemon stopped. It reports
server and channel IDs, part counts, input rows, distinct messages,
additional versions, repeated rows and skipped files. If the selected
parts cannot be compared safely, the summary marks counts unavailable.

```sh
wbg archives inspect ./exports/*.json
```

Unlock the vault before saving. Replace `GUILD_ID/CHANNEL_ID` with a pair
from the inspection output and confirm that you may retain that channel.

```sh
wbg archives import ./exports/*.json --channel GUILD_ID/CHANNEL_ID --consent
```

The command sends only the chosen channel to the local daemon and reports
skipped inputs. It accepts up to 64 files and 64 MiB in one selection. A
selected channel can contain up to 16 MiB and 20,000 messages.

To use a ZIP of DiscordChatExporter JSON files, save it as `export.zip` in your
current directory. The same limits apply to its JSON entries. Open the vault
before running the import and enter one authorized server/channel pair.

```sh
wbg archives inspect ./export.zip &&
  printf 'Enter the authorized server/channel ID pair: ' &&
  IFS= read -r wbg_discord_channel &&
  wbg archives import ./export.zip --channel "${wbg_discord_channel:?Enter a server/channel ID pair}" --consent
```

For an official Discord Data Package, save the ZIP as `package.zip` in your
current directory and list its eligible server channels.

```sh
wbg archives inspect-package ./package.zip
```

Inspection reads channel descriptors and works with the daemon stopped. After
unlocking the vault, enter one `guild_id/channel_id` pair from the output when
you are ready to confirm that you may retain that channel.

```sh
printf 'Enter the authorized server/channel ID pair: ' &&
  IFS= read -r wbg_discord_channel &&
  wbg archives import-package ./package.zip --channel "${wbg_discord_channel:?Enter a server/channel ID pair}" --consent
```

The command reads the selected transcript directly from the ZIP. It sends only
the package owner's messages and HTTPS attachment references from that channel to
the local daemon. Private chats, unrelated account files, and other transcripts
stay in the ZIP. The catalog accepts up to 20,000 ZIP entries and 2,048 channel
folders with an 8 MiB directory read budget. The selected transcript is
limited to 16 MiB and 20,000 messages.

If you already extracted the ZIP, select one numbered channel folder containing
`channel.json` and `messages.json`. Replace `c123456789` with its name.

```sh
wbg archives inspect-package ./messages/c123456789
```

Inspection works with the daemon stopped and prints the server, channel,
and message count. When you have confirmed you may keep the history, unlock
the vault and import that folder.

```sh
wbg archives import-package ./messages/c123456789 --consent
```

The browser picker also accepts the ZIP directly.
[Discord Data Package contents](https://support.discord.com/hc/en-us/articles/360004957991-Your-Discord-Data-Package)

For a Discrub ZIP, save it as `discrub.zip` and inspect the page groups.
Inspection works with the daemon stopped and reads the ZIP directory.

```sh
wbg archives inspect-discrub ./discrub.zip
```

For counts before saving, replace the sample channel and group with values
from your export. Each command inspects just the selected source locally.
An official package contains only the package owner's messages. Offline
Discrub inspection needs a matching server ID on every row. A gap between
ZIP page numbers can indicate an incomplete selection. Even consecutive
pages give no guarantee of full coverage.

```sh
wbg archives inspect-package ./package.zip --channel GUILD_ID/CHANNEL_ID
wbg archives inspect-package ./messages/c123456789 --summary
wbg archives inspect-discrub ./discrub.zip --group GROUP --channel GUILD_ID/CHANNEL_ID
wbg archives inspect-discrub --channel GUILD_ID/CHANNEL_ID ./discrub/*.json
```

Open the vault and use `wbg archives list` to find the destination server/channel
pair. Enter the exact group name from the inspection output. The import reads
that group's pages in numerical order and checks that every message belongs to
the selected saved server channel.

```sh
printf 'Enter the saved server/channel ID pair: ' &&
  IFS= read -r wbg_discord_channel &&
  printf 'Enter the authorized Discrub group name: ' &&
  IFS= read -r wbg_discrub_group &&
  wbg archives import-discrub ./discrub.zip --channel "${wbg_discord_channel:?Enter a server/channel ID pair}" --group "${wbg_discrub_group:?Enter a group name}" --consent
```

To add extracted Discrub JSON pages from the terminal, first import the
matching server channel. Then use its IDs from `wbg archives list` and confirm
that you may keep the history.

```sh
wbg archives import-discrub --channel GUILD_ID/CHANNEL_ID ./discrub/*.json --consent
```

Select up to 64 pages totaling 16 MiB and 20,000 messages. These limits also
apply to a selected ZIP group. Every page must
belong to the selected saved channel. Wobbegong checks the whole selection
before sending the selected transcript to the local daemon. Repeating an
import merges by message ID and keeps distinct observed versions. For ZIPs,
use the browser picker or select extracted JSON pages from the same channel.

An importer is a conspicuous local decrypting principal. Its future code may
read only the exact source data selected in an approved import plan, normalize
it locally, hand it to the authorized endpoint core over mutually
authenticated user-only IPC, and purge its staging state. It never receives a
carrier session, room keys, unrelated local history, a general keystore
handle, or permission to auto-forward data.

## Source authorization

Every import begins through exactly one documented official source mechanism:

1. a user-selected export archive obtained through the provider's supported
   export workflow;
2. an official least-privilege OAuth/API flow for data the authenticated
   account may retrieve;
3. an open protocol source the user controls or is authorized to access, such
   as IRC history or ownCloud WebDAV; or
4. a documented local client/plugin interface, only for the exact desktop
   application and fields that interface exposes.

Scraping, self-bots, consumer-token automation, browser-profile theft,
undocumented private APIs, audio-modulated data, or bypassing provider access
controls are not import mechanisms. A continuous connector is permitted only
when an official API and current policy permit the exact use. It is separately
revocable and cannot own or delete the portable Wobbegong identity.

Before reading source content, the client presents and records an immutable
import plan containing:

- source provider, instance, account, authorization mechanism, and granted
  scopes;
- selected rooms/channels/folders, date range, event and media types;
- estimated item count, encoded bytes, local scratch use, and network/API
  requests;
- known source omissions and retention limits;
- destination, initially an encrypted personal import vault by default;
- whether any destination recipients other than the importing account will
  receive a copy;
- staging, quarantine, checkpoint, purge, and cancellation behavior; and
- continuous-access, edit/deletion synchronization, and credential-revocation
  duties where applicable.

Changing the source, account, scope, date range, destination, or recipient set
requires a new explicit plan. A one-time import never silently becomes live
sync.

## Local plaintext trust boundary

The importer and endpoint core are the only ordinary components allowed to see
selected source plaintext during migration.

```text
official archive/API/open source
              |
              v
bounded local importer (plaintext trust warning)
              |
              v
quarantine -> normalize + provenance -> authorized endpoint encryption
                                                |
                                                v
                                  encrypted personal vault or room
```

The boundary has these rules:

- Run parsing out of process or in a denied-by-default sandbox with no LAN,
  metadata-service, arbitrary egress, persistence, or unrelated filesystem
  access.
- Give the importer one source capability, one bounded staging directory, and
  one authenticated local IPC endpoint. It may call `inspect`, `plan`,
  `read_next`, `checkpoint`, `stop`, and `purge_staging`; it may not call a
  carrier `open` or `send` method.
- Keep OAuth refresh tokens, app passwords, cookies where explicitly required,
  and archive decryption secrets in OS secure storage or a scoped operator
  secret broker. Never log, export, federate, or bundle them.
- Send normalized plaintext only to the endpoint core selected by the plan.
  The endpoint attaches provenance and encrypts before any homeserver,
  carrier, mailbox, cooperative host, or destination room sees the item.
- Display a persistent plaintext-import indicator and the exact selected
  source. Optional PCM capture through a supported desktop plugin requires an
  additional persistent recording indicator and explicit per-session consent.

Transport E2EE does not make a remote compute worker or cloud parser an
acceptable importer. Untrusted archives must not be sent to cooperative
compute for parsing.

## Staging, quarantine, and purge

Staging uses memory where bounded and practical; otherwise it uses an
encrypted, import-session-specific local directory. It must not use a shared
system temp directory, synced folder, cloud drive, crash-report attachment, or
ordinary search index. Filenames in staging are random and reveal neither the
source author nor destination room.

Every archive and attachment is untrusted. Before normalization:

- reject absolute paths, parent traversal, device files, links escaping the
  staging root, duplicate-path ambiguity, unsupported archive nesting, and
  case or Unicode collisions;
- bound compressed and expanded bytes, entry count, nesting depth,
  compression ratio, per-entry size, parse time, memory, CPU, decoded pixel-
  frame product, frame rate, duration, and output size;
- identify media by bounded content inspection rather than filename or
  provider MIME alone;
- never execute, mount, import macros, load remote fonts or media, render
  active HTML/SVG, deserialize executable model formats, or invoke a host
  shell; and
- preview media in a sandbox. Local malware scanning is opt-in and reports
  whether content or hashes would be disclosed to another service.

Checkpoints contain only the minimum encrypted session state needed for
idempotent resume. `Stop` halts new reads and reaches a documented quiescent
point; `purge_staging` deletes eligible local plaintext, parser caches,
thumbnails, and credentials created only for that session, then produces a
local audit summary of deleted, retained, and failed paths. Purge is attempted
after successful commit, cancellation, parse failure, authorization loss, or
expiry. A crash-recovery path must resume cleanup before another import reuses
the directory.

No deletion receipt proves that the source provider, an authorized recipient,
an external backup, or storage hardware erased its copy.

## Normalized provenance

Every committed imported item carries a device-signed provenance record inside
the destination encryption. The future versioned schema must include:

- importer and schema version;
- source provider/instance and encrypted source coordinates;
- source account and authorization mode without exporting its credential;
- claimed source author label and a separate verification state;
- source creation/edit time, import-observation time, and local commit time;
- source event kind and source-provided reply/thread/edit/reaction lineage;
- original-byte digest, detected media type and size, and transformation
  ancestry;
- selected source scope and destination plan identifier;
- completeness, omission, parse, attachment, edit, deletion, and uncertainty
  labels; and
- any current forwarding restriction or lifecycle deadline.

The device signature proves what the importing device observed and how it
transformed it. It does not prove that the external author created the item,
that a source timestamp is accurate, or that the export is complete. The UI
defaults to `Imported · original security unknown/platform-readable` unless
independently verifiable source evidence justifies a narrower label. Importing
an item into an E2EE vault does not retroactively make the source conversation
E2EE.

## Idempotency and equality leakage

Idempotency derives a destination- and source-scoped keyed identifier from the
private source coordinates, importer version, and logical source item/version.
Re-reading the same source version under the same plan updates or returns the
same imported lineage rather than materializing a duplicate. An edit becomes a
new version in that lineage; it does not overwrite historical provenance
silently.

Never publish a plaintext content hash, perceptual hash, deterministic
filename, global source ID, or cross-room imported-object ID. Two source
messages containing identical bytes remain separate events with separate
provenance. A local encrypted exact-byte cache may share storage internally,
but equality must not be visible to carriers, rooms, providers, or unrelated
imports.

## Identity mapping

An external account, nickname, display name, phone number, email address,
platform ID, or avatar is historical provenance, not a Wobbegong identity.
Imported content initially renders under a non-interactive source label such
as `Imported Discord author (unverified)`.

Mapping a source author to a local contact requires an explicit user decision
that shows the source evidence, affected import scope, and consequences. A map
does not grant the source account a device key, room membership, permission,
delivery route, moderation status, or cryptographic authorship. Conflicting
claims remain visible; matching strings never merge identities automatically.

## Completeness and fidelity

Before commit, the importer reports a completeness scope: provider, account,
selected locations, date interval, requested types, source mechanism, export
generation if known, and every known limit. Each field or attachment has one
of these distinct outcomes:

- `imported`;
- `not supplied by source`;
- `not requested`;
- `unsupported by importer`;
- `authorization expired or denied`;
- `malformed or rejected as unsafe`;
- `download or parse failed`;
- `deleted or edited at source`; or
- `source completeness unknown`.

Preserve replies, threads, timestamps, edits, reactions, captions, filenames,
attachments, and author labels only when the source actually supplies them.
Do not infer missing participants, fabricate chronology, collapse edits, or
describe one account's export as a complete two-sided conversation. Re-running
an import may discover more data; the earlier audit remains part of the
provenance rather than being rewritten as if it had always been complete.

## Destination and disclosure

The default destination is an encrypted personal import vault visible only to
the authenticated importing account. Copying an imported item into a shared
room is a separate action that displays the source-security label, provenance,
recipient set, attachments, and lifecycle implications.

For user-requested archive data, the user selects each disclosure subject to
ordinary room policy. For API-derived non-public data, copying is allowed only
when the provider's current policy permits that exact use and every destination
recipient remains authorized for the source object. Consent and authorization
evidence are retained privately. If distributed recipients make continuing
edit/deletion/revocation duties impossible to honor, the importer declares the
item or capability `local_only`, `non_forwardable`, or `unsupported` instead
of weakening the rule.

Imported data never automatically enters a native room, publishes to a public
endpoint, triggers a bot, becomes a message carrier, seeds cooperative storage,
or becomes compute input.

## Source deletion and lifecycle events

A user-requested archive is a copy the user brought to Wobbegong. Purging local
staging does not delete the archive or source account; deleting either requires
a separate explicit source operation and provider support.

Live/API-derived non-public data has stricter duties. The importer retains
private source coordinates and the policy generation needed to process edits,
deletions, permission revocation, token revocation, and compliance events for
every Wobbegong-controlled copy, index, thumbnail, and eligible key within the
current provider deadline. Deadlines and exact operations must be revalidated
before release; research-snapshot values are not permanent protocol constants.

Lifecycle outcomes distinguish:

- local copy and eligible key deleted;
- destination retraction requested;
- known destination acknowledged;
- retention or preservation rule prevents eligible local deletion;
- remote or recipient state unknown; and
- policy duty cannot be met, so further sync/forwarding is frozen.

No importer promises global erasure or revocation from a recipient who already
saved plaintext.

## Provider-specific limitations

This table states the conservative capability baseline. The source matrix's
dated citations must be rechecked before implementation or release.

| Source | Permitted initial import | Principal limitations |
| --- | --- | --- |
| Discord | User-selected data-package archive; separately authorized bot history only for channels in which the bot is legitimately installed and scoped | A user's package is not complete two-sided history. No self-bot, ordinary user token, scraping, undocumented client API, deprecated group-DM assumption, or native voice import. Privileged intents, dynamic limits, edits/deletions, and attachment failures remain explicit. |
| TeamSpeak | User-controlled TS3 configuration/log/export material and a desktop-only TS3 plugin for explicitly selected visible text/files; optional PCM only with persistent consent | TS6 ServerQuery is administration/query, not a client history or media API. No HTTP Query, broad `serveradmin`, undocumented TS6 client/media import, background PCM capture, or claim of TS6 voice/video/screenshare history. |
| IRC/IRCv3 | User-selected logs or authorized history exposed by the user's client/network | History availability, server-time, message IDs, edits, reactions, and account identity vary by network and extension. Nicknames do not establish authorship. Gaps, disconnects, truncation, and server retention are explicit. |
| Mastodon/ActivityPub | User export or authorized API data for the selected account and instance | Federation gives no globally complete history. Account moves do not generally import posts/media or every relationship; private mentions are server-readable, not Wobbegong E2EE. Published/public material and private native rooms remain distinct. |
| X/Twitter | User archive or currently authorized legacy-DM/API data | API history windows and policy duties may be narrower than the archive. No undocumented XChat content path. Recipient intent, edits/deletions, token revocation, dynamic quotas, and current offline-content lifecycle deadlines must be enforced. |
| Facebook/Messenger | User-selected Accounts Center/personal export; approved Page inbox data through the official business interface | Generic personal or group-message automation is disabled. Page access, app review, recipient-initiated windows, token custody, and export incompleteness apply. A business connector is not permission to scrape a consumer account. |
| Instagram | User-selected Accounts Center export; approved professional-account conversation data | Requires the supported professional/business interface and current review. Generic personal relay is disabled, recipient initiation and messaging windows apply, and group messaging is not assumed. `HUMAN_AGENT` is not an automation loophole. |
| ownCloud | User-selected WebDAV files, folders, and shares through HTTPS and a revocable token/app password | The server may omit or withhold data; ETag or a signed old head does not prove latest completeness. Classic and Infinite Scale capabilities differ. Preserve share/auth context privately, bound resumable downloads, and treat first-contact freshness as unknown without retained/witnessed state. |

GitHub, GitLab, Forgejo, and CI sources belong to separately scoped extension
and webhook specifications rather than silently becoming history importers.
YouTube/PeerTube is a consented media-provider/watch-state adapter, not a
conversation importer or media tunnel. IP, TCP, UDP, Tor, and I2P are transport
layers and grant no import authority by themselves.

## Failure states and release gates

An importer fails closed with a structured reason. Authorization failure,
unsupported fields, missing source data, partial history, malformed archives,
unsafe media, provider throttling, attachment failure, identity ambiguity,
checkpoint corruption, deletion-policy conflict, and local purge failure are
different states. Successfully imported items remain usable if a later source
request fails, subject to their recorded lifecycle policy; failure must not
silently relabel them complete.

Before any importer is called supported, fixtures must demonstrate:

- path traversal, archive bombs, parser crashes, active content, malicious
  media, duplicate paths, and resource exhaustion remain inside every bound;
- packet captures, logs, crash reports, and non-importer processes contain no
  plaintext canary, filename, credential, or global equality identifier;
- re-polling an exact source version is idempotent while edits form one visible
  lineage;
- incomplete, missing, failed, unsupported, and unauthorized fields remain
  distinguishable;
- external author labels cannot impersonate Wobbegong identities;
- no item enters a shared destination without the recorded plan and required
  source-recipient authorization;
- cancellation, crash, credential revocation, success, and parse failure all
  reach bounded cleanup and report retained data honestly; and
- live API edit/deletion/revocation fixtures update or remove every eligible
  Wobbegong-controlled copy within the revalidated policy or freeze the
  capability as local-only/non-forwardable.

The personal archive restart check covers explicit consent, private-chat
rejection, local encrypted storage, overlapping versions and local removal.
The remaining importer release cases apply to the broader migration and
connector paths.

## Moratoria

Import work preserves both active moratoria:

- The **crypto-economic moratorium** forbids treating imported messages,
  archives, benchmarks, storage, or provider records as service evidence,
  token value, a reward source, a bid, a wallet import, or authority to enable
  a market. Imports remain outside federation settlement and personal 1:1
  storage matching.
- The **workload-safety moratorium** forbids executing requester-supplied code,
  imported binaries, plugins, models, serialized operators, shaders, private
  AI data, or training/fine-tuning through cooperative compute. Quarantine and
  parsing do not authorize execution or external job intake.

Lifting one gate does not lift the other, and implementing an importer does not
lift either.
