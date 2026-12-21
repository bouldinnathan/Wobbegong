# Transport architecture and policy

This is the maintained transport specification for Wobbegong. It separates
the portable primitives that exist in the repository from the network,
cryptographic, adapter, and client work that remains to be built. The detailed
provider research snapshot remains in
[`TRANSPORT_AND_IMPORT_MATRIX.md`](../TRANSPORT_AND_IMPORT_MATRIX.md); its live
policy and platform facts must be rechecked before enabling an adapter.

Passing a Rust test in the current workspace is not evidence that a packet has
crossed a network, that an endpoint encrypted real content, or that a platform
is supported.

## Development daemon transport decision (NET-09)

**Keep messaging on TCP.** The [daemon](../crates/wbg-daemon/src/service.rs)
disables QUIC. An outbound TCP tunnel to an approved router lets a client
behind NAT receive messages without a port forward. A bound route uses
`tunnel://` in place of the client's listening address. The adjacent router
still sees the client's IP. [Nearby discovery](../crates/wbg-daemon/src/lan_discovery.rs)
uses UDP 19410 for local TCP address hints only. Keep that port local.

**Check consent before probing.** In [relay-only mode](../crates/wbg-daemon/src/network.rs),
require a [router tunnel route](../crates/wbg-daemon/src/dm_route.rs) before
sharing a route or sending a DM. Queue pending messages if the permitted path
disappears. A router pin grants no permission to expose a client's address to
a contact. Direct candidate exchange, NAT probing and hole punching would
require both peers' prior consent. Preserve offline, saved-router, strict
forwarding and mesh restrictions on every retry. The encrypted outbox
records whether a sealed DM used a tunnel return address. Hold unmarked
or direct-address copies while Router only is active. The same rule
applies to queued control frames except address-free receipts and route
updates that already require tunnels.

**QUIC remains experimental.** [Overlay TLS](../crates/wbg-overlay/src/quic.rs)
uses self-signed certificates. [Bootstrap](../crates/wbg-overlay/src/node.rs)
checks a hop challenge and an optional pin, but raw sends open a separate
connection. A peer entry has no transport field and can exist without a
bound tunnel. The [loopback tests](../crates/wbg-overlay/src/tests.rs) cover
QUIC bootstrap, sealed delivery and malformed frames, plus a separate TCP
tunnel and mailbox scenario. The [pinned private carrier](../crates/carrier-quic/README.md)
is a separate implementation.

**Handoff remains TCP-only.** The [transit test](../crates/wbg-daemon/src/transit_tests.rs)
checks a change of intermediary and two queued DMs arriving in order after
reconnection. Before enabling QUIC, bind each transport session to the
approved peer, keep TCP and UDP endpoints distinct, and verify both handoff
directions with delayed and duplicate packets. Preserve message IDs and
per-contact order across retries. Only recipient acknowledgement confirms
delivery.

## Offline DM files

In development builds on Linux, the local CLI uses owner-only IPC to
transfer a pending DM. Choose plain text up to 32 KiB without edits, replies,
attachments or automatic link previews. Both people must already have
verified each other and established a messaging session. Restricted
meshes, **Router only** and strict routing are excluded. This WBG0 handoff
is separate from the native secure v1 file carrier.

If an authenticated edit reached the receiving device before the original,
development builds reject that original as an offline file. Reconnect through
your approved routers so the recipient can receive the edited message and
send a normal receipt.

On both computers, open **Mesh**, choose **Offline** with strict mode off
and select **Save for next launch**. Restart, unlock your usual vault and
confirm Offline is active. The `--offline` launch flag alone is insufficient.
Run the commands as the same Linux user who started the app. For each import,
replace `CONTACT_ID` with the **other person's** verified ID from your own
`wbg contacts list`.

1. **Sender** — Send the text while offline. Find the pending message ID
   and export it to a new folder. A message queued for a router tunnel
   before going offline must still travel through the router.
   Transfer the entire `message` folder to the recipient.

   ```sh
   wbg dm pending
   wbg dm export-file MESSAGE_ID ./message --consent
   ```

2. **Recipient** — Import using the sender's contact ID. For the receipt,
   replace `MESSAGE_ID` with the ID printed by the import. Transfer the
   entire new `receipt` folder back to the sender.

   ```sh
   wbg dm import-file CONTACT_ID ./message --consent
   wbg dm export-receipt MESSAGE_ID ./receipt --consent
   ```

3. **Sender** — Import the receipt using the recipient's contact ID.

   ```sh
   wbg dm import-file CONTACT_ID ./receipt --consent
   ```

The WBG0 envelope seals identity and text. Anyone carrying the folder can
see the padded size and number of parts. Keep all parts together without
extra files or links. Import leaves the files in place and rejects replays.
The seven-day window for both transfers starts when the sender created the
original DM. Check both clocks. Deleting the original cannot recall copies
already carried away. Export leaves the sender's journal unchanged. While offline,
delivery stays unconfirmed until the sender imports a verified receipt.
The manual receipt confirms delivery only. Viewing the DM can queue a
normal read receipt for the next network connection.
Restore your usual Mesh settings and restart to resume network delivery
and retries.

### Offline message codes

Development builds also let the [Android trial](../clients/wobbegong-android/README.md#exchange-a-message-offline)
and Linux exchange one sealed line. The same verification, active Offline
mode, seven-day window and plain-text limits apply. Use one code per message
or receipt. A code starts with `WBG-DM1:` and contains a single sealed
envelope. Treat the entire line as private. Avoid shared clipboards, shell
history and automatic cloud sync.

On Linux, run `wbg dm pending` and choose the pending message. These
commands prompt for IDs and create private files without overwriting an
existing one. Give only the resulting code file to the intended contact.

```sh
(
  umask 077
  set -C
  printf 'Pending message ID: ' && read -r message_id &&
  wbg dm export-code "$message_id" --consent >message.wbgdm
)
```

For an incoming message or delivery receipt, save the line as a plain-text
file. Enter the other person's verified account ID from `wbg contacts list`.
The CLI takes the code from redirected input, never from a command argument.

```sh
(
  printf 'Verified contact ID: ' && read -r contact_id &&
  printf 'File containing one encrypted code: ' && read -r code_file &&
  wbg dm import-code "$contact_id" --consent <"$code_file"
)
```

After importing a **message**, use the message ID printed by the import
command to create a delivery receipt. Return the receipt to the sender,
who imports it with the preceding command or the Android import dialog.

```sh
(
  umask 077
  set -C
  printf 'Received message ID: ' && read -r message_id &&
  wbg dm receipt-code "$message_id" --consent >receipt.wbgdm
)
```

Check that each export succeeded before sharing. A failed command can
leave an empty or incomplete file. Keep prior files separate for each
message. The Android trial uses its private app session. An ordinary
paired browser has no access to these transfer commands.

### File format and permissions

The [carrier API](../crates/carrier-api/README.md) defines the versioned
sealed-submission contract. The Linux file commands use the owner-only
`/api/v1/host/dm-file/export` and `/api/v1/host/dm-file/import` routes.
Neither API accepts a filesystem path. Only the local CLI opens files.
The browser cannot invoke the host routes. A contact ID on a command
line may remain in shell history.

Each `part-NN.wbg` carries `WBGDMF`, version byte 1, a zero-based index
byte, the whole envelope length as a four-byte big-endian integer, a
32-byte BLAKE3 checksum of that ciphertext and up to 2,048 bytes of the
envelope. There are at most 64 parts. The index determines the order.
The checksum detects copying errors. The recipient opens the sealed
envelope, checks the verified contact's signature over the recipient and
frame, then validates the existing DM ratchet or delivery proof. A stale
return route from a file never replaces the current route.

### Small offline Linux appliance prototype

The prototype runs one Wobbegong endpoint on each isolated network.
Each endpoint stays off between transfers. The owner starts it with the
same local vault, unlocks it, carries selected encrypted files and shuts
it down again. There is no polling service, always-on bridge or stored
passphrase. Each site keeps its own account and history.

Use two disposable **development** accounts. While connected, verify
each other and exchange a DM and receipt. On both, save Offline with
strict mode off, restart and check the active mode. Stop both processes
before disconnecting the networks. Keep clocks accurate.

On a Linux host with a systemd user session, try this resource limit
from the root of a development build. Give the absolute path to the
stopped test profile. A hard memory limit can terminate the process.
Keep this experiment separate from your everyday account.

```sh
printf 'Stopped test profile: ' && IFS= read -r profile &&
  test -f "$profile/vault.db" && test -f "$profile/vault.salt" &&
  systemd-run --user --quiet --wait --pipe --collect --unit=wbg-offline-trial \
    -p CPUQuota=25% -p MemoryMax=256M -p NoNewPrivileges=yes \
    --setenv=TOKIO_WORKER_THREADS=2 \
    "$PWD/target/debug/wbgd" --data-dir "$profile" --offline --no-relay-discovery
```

Use a second terminal on that host. Enter the same profile path. Check
that the diagnostic says automatic connections are off. It cannot tell
you whether you saved Offline in Mesh, which is required separately.

```sh
printf 'Same test profile: ' && IFS= read -r profile &&
  test -f "$profile/vault.db" &&
  "$PWD/target/debug/wbg" --data-dir "$profile" account unlock &&
  "$PWD/target/debug/wbg" --data-dir "$profile" doctor
```

For the [file exchange](#offline-dm-files), replace `wbg` with
`"$PWD/target/debug/wbg" --data-dir "$profile"`. When you finish,
run `systemctl --user stop wbg-offline-trial.service` on that host.

In the Linux trial, the entire fixture shared a quarter of one CPU and
256 MiB of memory. After contact setup, the two clients ran in distinct
network namespaces with only loopback. A test clock advanced only in the
disposable processes. No system clock change is needed for normal use.

| Simulated day | What happened after restart |
| --- | --- |
| 0 | The sender queued and exported three DMs. Export confirmed none of them. |
| 5 | The recipient imported two messages once each, rejected replays and exported delivery receipts. |
| 6 | The sender imported one receipt. It confirmed only the matching message. A second import failed. |
| 8 | Both devices retained the earlier results. The third message and the delayed second receipt had expired. Both stayed unconfirmed at the sender. |

This demonstrates delayed delivery and confirmation of selected text.
It does not synchronize whole histories. The limits exercise a small
Linux configuration. They do not measure power use, battery life or
eight real days of operation.

## Current implementation boundary

The following table covers the portable transport crates separately from
the development daemon above.

| Area | Current repository status | Not established |
| --- | --- | --- |
| Ciphertext frames and path envelopes | `wobbegong-protocol` implements bounded `CiphertextFrame` and `OpaqueEnvelope` values, conservative receiver policy, canonical admission bytes, explicit carrier capabilities, and replay admission | Content encryption, path AEAD, wire serialization, sockets, peer authentication, durable replay recovery, or delivery |
| Replay admission | An in-memory `ReplayWindow` uses a mandatory two-phase verifier, global path/epoch/sequence replay keys, effective-scope quotas, retained ambiguous claims, and expiry | A production claim store, crash-safe journal, path-epoch authority, or cross-device replay state |
| Transport-neutral delivery orchestration | `wobbegong-messaging-core` models bounded process-local delivery records, opaque route capabilities, carrier direction/mode/operation gates, submission/cancellation, ambiguity fencing/reconciliation, retryable unavailability, exact terminal ciphertext reclamation, expiry, and monotonic carrier-local progress | A production encryption permit, endpoint/device acknowledgement verifier, stable wire codec, fragmentation, durable queue/tombstones, inbound orchestration, adapter, route planner, or network delivery |
| Participating relay accounting | `wobbegong-relay-pool` implements qualified offers, independent lower-bound measurements, reservations, verified-delivery settlement state, bounded retained state, authenticated time/authority watermarks, and a crash-safe local store | Packet forwarding, tunnel construction, congestion control, NAT traversal, an open relay, proof of physical independence, or value-bearing settlement |
| Mobile policy | `wobbegong-platform-policy` rejects unsupported push modes and unsafe mobile contribution roles | Native push, OS observations, networking, task cancellation, or a mobile client |
| Adapters and routing | `wobbegong-carrier-file` implements a bounded authenticated physical adapter for sealed v1 submissions. An opt-in `wobbegong-carrier-quic` path exchanges canonical sealed submissions with one explicitly pinned private peer. Native recovery uses it for one revocation and application receipt per attempt. | General native endpoint integration, production online adapter admission, routing and failover, WIT isolation, TURN/SFU, Tor/I2P and IRC bindings, and ownCloud mailboxes remain open. |

The current crates accept synthetic ciphertext produced by tests. They contain
no fallback encryption and must never be given plaintext merely to make a demo
work. The public messaging-core constructor supplies no encryption permit, so
its production queue fails closed before retaining or inspecting an envelope.

## Six-layer model

Every normal persistent event follows six distinct layers. An implementation
must keep their types, authorities, and logs separate.

1. **Canonical content event.** The authorized endpoint core holds the
   semantic event, sender/room context, reply and edit lineage, filename and
   media metadata. No carrier adapter may access this value.
2. **Inner content protection.** A reviewed endpoint protocol authenticates
   and encrypts the event for its authorized recipients. MLS is the intended
   group-key framework, but the complete asynchronous messaging and direct-
   message constructions still require ADRs and interoperability work.
3. **Ciphertext frame.** The already protected object is split into bounded
   opaque frames with authenticated reassembly and deduplication information.
   The current Rust `CiphertextFrame` is only a bounded container; it does not
   fragment, encrypt, or authenticate content.
4. **Path envelope.** A fresh path-scoped wrapper binds replay epoch,
   sequence, expiry, lane, padding, route policy, and downgrade protection.
   Online paths require a peer-authenticated session and fresh path AEAD;
   offline mailbox wrapping requires a separately reviewed asynchronous
   construction. Neither construction is implemented.
5. **Carrier binding.** One sandboxed adapter handles carrier encoding, MTU or
   payload limits, acknowledgements, congestion/backoff, rate limits, and
   cancellation. It receives only the opaque path envelope and a narrowly
   scoped route capability.
6. **Physical/platform path.** IP, a direct link, a relay, an anonymity
   overlay, an IRC network, an object store, or a closed-platform API may
   copy, delay, reorder, modify, censor, or delete the envelope. It is never an
   identity or content authority.

Live encoded media does not travel through this generic store-and-forward
pipeline. A future `ProtectedMediaFrame` binding will accept endpoint-applied
SFrame ciphertext plus only the RTP/SFU fields needed for packetization,
layers, congestion control, and deadlines. It may not receive raw samples,
unprotected encoded frames, or SFrame keys. Signaling may use the ordinary
`RealtimeSignal` envelope lane; media frames themselves may not.

## Opaque envelope contract

The current wire-model version is `1`. Its public envelope fields are:

- a random path-scoped tag, never a portable identity or room identifier;
- a nonzero path epoch and nonzero monotonic sequence;
- sender-declared creation and hard-expiry times;
- a coarse `Control`, `Event`, `Bulk`, or `RealtimeSignal` lane;
- a 1, 4, 16, or 64 KiB padding class; and
- one or more ciphertext frames, each carrying a versioned crypto-suite label
  and opaque ciphertext bytes.

The suite label, lane, padding class, time values, path tag/epoch/sequence,
frame count, and encoded sizes are metadata visible at this boundary. A
production encoding must not add a user, room, filename, content kind, stable
cross-route event identifier, social-graph identifier, content key, or decrypt
operation.

Current hard ceilings are 64 KiB per ciphertext frame, 256 frames per
envelope, 64 KiB aggregate ciphertext per envelope, 64 KiB admission proof,
1,000,000 replay records globally, and 65,536 replay records per authenticated
effective scope. Receiver policy can and normally should choose lower limits.
The conservative policy accepts only version 1 `Control` and `Event` envelopes,
at most 16 frames, a five-minute lifetime, and 30 seconds of future clock lead.

These are denial-of-service ceilings, not recommended application message
sizes and not a complete wire specification. Large objects require a future
bounded chunk/manifest protocol rather than raising the envelope ceiling or
using IP fragmentation.

### Admission and replay

Receiver admission is intentionally two phase:

1. A side-effect-free verifier authenticates the complete canonical envelope
   and returns a fixed claim identifier plus an effective peer/operator scope.
2. The replay window checks static policy, global path/epoch/sequence reuse,
   global and per-scope retained-state quotas, and conflicts with retained
   pending claims before any capability budget is consumed.
3. The exact claim is prepared before an idempotent external commit. An exact
   committed result is promoted to accepted only when the local prepared or
   ambiguous record is retained. Definitive rejection frees the pending slot;
   ambiguity remains quarantined and consumes its bounded slot.

`ReplayWindow` is currently memory-only. Production admission must durably
record preparation before the external commit and accepted promotion before
delivery, then reconstruct accepted, pending, expiry, and effective-scope
state after restart. Otherwise it must rotate to an independently authenticated
new path epoch before accepting traffic. Reopening an empty window is not
recovery.

## Carrier capability and isolation contract

The implemented `CarrierCapabilities` record has only an adapter-local ID,
supported coarse lanes, maximum encoded payload, and independent flags for a
reliable stream, datagrams, store-and-forward, and peer-IP exposure. Its
`supports` check rejects malformed records, unsupported lanes, and oversized
payloads. It does not probe an adapter, authenticate the record, or open a
session.

`wobbegong-messaging-core` adds a separate in-process profile for coarse lanes,
directionality, online/store-forward/physical-handoff mode, explicitly
supported operations, ciphertext retention bounds, and in-flight limits. It
rejects incoherent combinations such as an outbound-only receiver or a
physical handoff claiming live health, remote probing, or retraction. Its byte
limit is explicitly ciphertext-only rather than a link MTU or encoded size;
the latter requires the still-absent canonical codec and fragment protocol.
Carrier progress is monotonic and duplicate/reorder safe, but no carrier event
can create a recipient-device acknowledgement. A missing or invalid submit or
cancel result is fenced from blind retry, while an explicit unavailable result
can retry with the same process-local operation identity. Receipt identifiers
are unique within an adapter. Terminal records can release exact ciphertext
capacity without reusing a local delivery ID; this is not a substitute for the
durable authenticated tombstones and crash-safe operation IDs still required
across restart.

A future signed capability record must additionally declare runtime payload
limits and expansion, reliability and ordering, one-to-one/group behavior,
latency class, account/webhook needs, metering, current rate budget,
background restrictions, observed metadata, native provider encryption,
policy risk, and the last policy review. Carrier and importer capabilities are
separate; permission to read an archive never grants an opaque relay session.

Adapters run out of process or behind a denied-by-default component boundary.
The intended asynchronous surface is `probe`, `open`, `send`, `receive`,
`acknowledge`, `cancel`, `health`, and `close`. It exposes no plaintext, key,
decrypt, general filesystem, arbitrary network, or general keystore method.
Each adapter receives one path-specific short-lived capability and only its own
credential. Server-confidential webhook or bot credentials belong in a
separate operator connector; native public clients use system-browser OAuth
with PKCE and no embedded client secret.

The carrier API and physical-file bundle formats are bounded and versioned, and
the file adapter implements the carrier contract for physical handoff. That
adapter authenticates a bundle containing already sealed submissions; it does
not encrypt the exposed route metadata, establish a live peer session, or
provide a durable production queue. Its in-process staging is not a network
route. The Quinn crate's `experimental-private-network` feature opens an
explicit private or loopback socket for one provisioned peer. It checks mutual
TLS credentials and exact certificate pins, accepts only bounded canonical
submissions for its configured routes, and reports transport intake. The opt-in
native recovery command wraps a revocation in three Standard-lane envelopes and
verifies the application receipt in native custody. General outbox dispatch,
automatic route selection, and production network admission remain open.
`wobbegong-messaging-core` keeps
remote sending closed until it has a reviewed endpoint and path permit.

### Example carrier profiles

These are mappings into the capability model, not implemented adapters or QoS
equivalence claims:

| Example | Honest profile shape | Additional blockers |
| --- | --- | --- |
| Tor or I2P | `Online` or separately justified `StoreAndForward`; direction and probe/health operations only when the concrete overlay binding can substantiate them | Local-router binding, peer authentication, path wrapper, anonymity-only no-fallback policy, timing/size metadata review |
| MeshCore or Meshtastic | Normally `HalfDuplex` plus `StoreAndForward`, small ciphertext bound, no live-health assumption, and no real-time media lane | Canonical compact wire bytes, authenticated fragmentation/reassembly, radio MTU/duty-cycle/airtime limits, durable queue, device integration, hostile-radio tests |
| Removable file, printed code, manual courier, or carrier pigeon | `PhysicalHandoff`, normally one direction and `Submit` only; `Cancel`, `RemoteProbe`, and `LiveHealth` are invalid | Multi-day authenticated expiry policy, durable export/import and replay state, tamper/truncation/rollback handling, custody UX, recipient acknowledgement |
| Direct QUIC/WebRTC data path | `Online`, normally bidirectional, with only measured lane/operation claims | Authenticated session/path AEAD, anti-amplification, congestion control, NAT/relay policy, reconnect and failover tests |

Interchangeability is therefore conditional on lane, direction, operation, size,
expiry, privacy floor, and delivery semantics. A store-forward radio or physical
bundle cannot satisfy a live-media request merely because it can eventually
move the same inner encrypted event.

The current reconciliation methods accept values from their trusted caller;
they do not query or cryptographically authenticate a carrier. A production
adapter boundary must establish that evidence before invoking them.

## Lane scheduler

The target scheduler is a bounded weighted-fair scheduler, not unbounded strict
priority. Each lane has a configured floor, ceiling, queue bound, expiry or
deadline, and overload behavior. Protected floors are reserved before
accepting optional work.

| Service lane | Normal treatment | Current primitive |
| --- | --- | --- |
| `CONTROL` | Highest protection; reliable session, membership, key-state, and safety traffic | `Lane::Control`; `RelayLane::Control` |
| `AUDIO` | Deadline traffic; preserve a nonzero floor and drop late frames | Future media binding only |
| `TEXT/EVENT` | Reliable, causally ordered/idempotent at the application layer | `Lane::Event`; `RelayLane::Event` |
| `VIDEO_BASE` | Deadline traffic; degrade resolution/rate before audio or control | Future media binding only |
| `VIDEO_ENHANCEMENT` | First media layer shed under pressure | Future media binding only |
| `USER_BLOB` | Resumable bulk with bounded concurrency | `Lane::Bulk`; `RelayLane::UserBlob` |
| `CACHE` | Opportunistic and expendable | Not implemented |
| `AUDIT/REPAIR` | Normally spare-capacity work; a small critical-repair floor activates near durability danger without consuming control/audio minima | Not implemented |
| `COMPUTE_SPOT` | First optional class stopped under shared-resource pressure | Not implemented and workload moratorium-gated |

`RealtimeSignal` is encrypted call signaling, not permission to place live
audio or video into a reliable data-channel queue. The current Rust types do
not implement fair queues, traffic shaping, process cancellation, or an
aggregate share controller.

## Route negotiation and failover

The route planner is endpoint-local and must follow this order:

1. Receive a short-lived, recipient-encrypted, device-signed route bundle from
   an already verified contact, a high-entropy one-use invitation, or a
   reviewed PAKE-assisted exchange. A carrier login, IRC nick, onion address,
   DHT record, or TLS server identity is not Wobbegong peer authentication.
2. Apply both endpoints' privacy floor, direct-IP consent, platform support,
   lane, payload, cost, battery, and carrier policy before probing. Anonymity
   mode performs no clearnet DNS resolution, direct ICE gathering, or social-
   platform probing.
3. Authenticate a fresh live-path handshake to the device and conversation or
   call epoch. Do not place state-changing messages in replayable 0-RTT data.
   An offline mailbox instead uses an ADR-selected asynchronous wrapper to an
   expiring route prekey, never the long-lived portable identity key.
4. Select independently capable paths by lane. Direct or one-hop datagram
   paths serve live media; reliable streams serve control/events; resumable
   streams, verified swarms, or blob/mailbox paths serve bulk data.
5. For reliable make-before-break, validate the successor first and give every
   copy a fresh path session, nonce space, outer wrapper, and padding. Reuse
   only the already-safe inner ciphertext. Deduplicate after authenticated
   reassembly and apply an event once at the application layer.
6. For live media, establish or migrate a proper WebRTC/QUIC media path while
   preserving SFrame/RTP counter and call-epoch safety. Drop obsolete frames;
   do not replay them as reliable events.
7. Expose `queued`, `submission ambiguous`, `carrier accepted`, `partially
   delivered`, `cancellation ambiguous`, `cancellation too late`, `device
   acknowledged`, `expired`, `blocked by policy`, and `unavailable` as
   different states. A carrier receipt is not recipient delivery, and a
   definitive too-late cancellation can never later become cancelled.

An evidence-only signed, recipient-encrypted route-bundle composition now has
[canonical schemas and context binding](schemas/secure-v1/canonical-cbor-profile.md#signed-recipient-encrypted-routes-schemas-932).
Its opener authenticates the intended recipient and issuer's current device
signature. Model and native owners now implement bounded sealed epoch/conflict
retention, fresh stored-route selection and issuer-owned next epochs with exact
ciphertext retries and optional owned bootstrap reservations. Native acceptance
remains open. Trusted core time, privacy/consent policy, lifecycle publication,
live-path handshake, route planner, multipath controller and full application
delivery remain incomplete. The process-local messaging-core states above remain
an isolated orchestration contract with no public production send path.

## NAT traversal and discovery

Direct paths use authenticated QUIC or WebRTC/ICE only after mutual consent to
peer-IP exposure. ICE may try host, server-reflexive, and relay candidates under
the selected privacy policy. Relay-only mode must avoid exposing host or
server-reflexive candidates to the peer. TURN hides peer addresses from one
another but still observes both network endpoints, timing, and traffic sizes.
A node behind CGNAT or a symmetric NAT needs a reachable external TURN/SFU,
another public tunnel, or a different store-and-forward route for the affected
lane; a direct-path success claim is not valid otherwise.

LAN discovery must reveal no globally stable identity. Public rendezvous or
DHT records must be blinded, scoped, signed, short-lived, bounded, and fetched
through several independently configured bootstrap views. The required
enumeration/poisoning/eclipse/correlation ADR and implementation do not exist.
Manual QR/file exchange, cached verified contacts, friend introduction, Tor
onion endpoints, I2P destinations, operator-selected directories, and
encrypted ownCloud mailboxes remain planned alternatives so DNS and project
infrastructure are never mandatory.

Tor is a stream-oriented privacy route, not a generic UDP or HD-video path.
I2P Streaming and small datagram behavior must be measured separately. Neither
network removes endpoint compromise, traffic correlation, blocking, or local
router trust concerns.

## Native participating relays

Native relay participation is explicit, revocable contribution. It is not
enabled by account creation and does not make a machine an open proxy.

- A signed `RelayOffer` is only an eligibility hint and adds zero useful
  supply or credit by itself.
- Independent, fresh lower-bound measurements must qualify the exact offer
  generation. Different labels do not establish independent uplinks.
- An endpoint builds lane- and privacy-specific pools from qualified offers,
  local observations, bounded exploration, and conservative operator/link/
  failure-domain diversity signals.
- Every hop has a short expiry and a worst-case byte/bitrate/duration/fanout
  reservation descending from one installation-wide physical capacity
  allocation. Retries, standby paths, and duplicated traffic consume the same
  aggregate user share.
- A relay may forward only to the capability-bound next hop. Destination,
  port, dial-attempt, amplification, connection, packet, byte, CPU, memory,
  queue, and proof-work budgets are mandatory before network use.
- One aggregate share controller must honor the user's upload percentage,
  foreground reserve, schedule, metering/roaming, battery/power, lane choices,
  and immediate pause. It may never silently raise a limit.
- Only independently accepted useful delivery may produce a provisional
  receipt. Idle reservations, offers, heartbeats, and self-created demand earn
  nothing.

The relay-pool crate implements much of the deterministic offer, measurement,
reservation, expiry, settlement, and recovery accounting above for `Control`,
`Event`, and `UserBlob`. It does not forward packets or implement the share
controller. Its receipts are provisional and valueless; exact declared link
deduplication does not prove unique hardware, operators, or physical paths.

Capacity is reported per lane as measured useful supply minus useful payload
demand and protocol overhead, with confidence bounds and relay amplification.
More users improve bandwidth only when the lower confidence bound of their
new reachable, correct supply exceeds the upper confidence bound of their new
demand plus discovery, probes, extra hops, standby, retries, FEC, and churn,
while the lane SLO still passes. Account or node count is never capacity.

## Metadata budget

Encryption hides content, not all observations. Every implementation must
publish the exact fields it exposes and the observer that receives them.

| Boundary/observer | Unavoidable or currently modeled observations | Forbidden disclosure |
| --- | --- | --- |
| Carrier adapter | Adapter-local route handle, envelope version, lane, padding class, times, path epoch/sequence, frame count and sizes, crypto-suite label, carrier credentials needed for that route | Plaintext, filename, room/contact identity, content key, cross-route event ID, other adapter credentials |
| Direct peer/network | Both endpoint addresses, timing, sizes, loss and path changes | Direct candidates without mutual consent; portable identity as a routing handle |
| Native relay or TURN | Adjacent endpoint addresses, reservation/capability, lane/bitrate class, timing, sizes, failure behavior | Content keys, arbitrary destination authority, semantic object identifiers |
| SFU | SFrame ciphertext and allowlisted RTP/SFU routing, layer, timing, and congestion fields | Raw or unprotected media, SFrame keys, unrelated room history |
| Tor/I2P local router and overlay | Local use, destination/tunnel handles, timing and traffic volume according to that overlay | Clearnet fallback or direct probing while anonymity-only policy is active |
| Mailbox/blob host | Random object/mailbox handles, account or capability, sizes, timing, quota, network source, access pattern | Filename, content, room identity, recipient key, claim of recipient delivery |
| Closed platform | Platform accounts/channels, connector identity, IP/device data, social graph already visible there, timing, size, frequency, rate/policy failures | Wobbegong plaintext or keys; a claim that provider-native encryption protects Wobbegong content |

Metrics and logs use rotating route-local identifiers and aggregate lane
statistics. They must not contain conversation plaintext, filenames, content
hashes, stable cross-route identifiers, keys, imported content, or object
semantics.

## Availability and degradation

The transport availability claim is deliberately conditional:

> If uncompromised endpoints already possess verified contact state, and at
> least one mutually permitted carrier capable of the requested lane remains
> reachable under that carrier's documented assumptions, they can establish
> or resume an authenticated encrypted path without a mandatory project-
> operated service.

This does not promise delivery during total isolation, jamming, endpoint or
key compromise, loss of every bootstrap, provider suspension, or blocking of
every capable route. A store-and-forward path can preserve queued events while
live media remains unavailable. IRC or ownCloud may carry small events or
files but cannot preserve a call. An SFU failure normally requires reconnect,
ICE negotiation, and call rekey; warm alternatives can reduce the gap but are
not seamless stateful failover.

Losing a proprietary adapter must affect only that adapter. Native direct and
relay paths, private federation, Tor/I2P, ownCloud, local history, and portable
identity remain independent. If no permitted path exists, data stays locally
encrypted until expiry or an eligible path returns; the UI reports the exact
degraded state and never fabricates `sent`.

## Moratoria and promotion gates

Transport work does not lift either active moratorium:

- The **crypto-economic moratorium** permits specifications, valueless local
  fixtures, and deterministic simulations but forbids live transferable
  credits, economic rewards, validator markets, auctions, wallets, and
  value-bearing relay settlement. Relay receipts remain provisional.
- The **workload-safety moratorium** forbids external anonymous job intake,
  requester-supplied or arbitrary code, private AI work, and training or
  fine-tuning. A transport capability may not be used to smuggle such work
  into a contributor.

Before any carrier is called supported, tests must show that packet captures
and adapter logs contain none of the plaintext canaries; malicious adapters
cannot request keys, plaintext, unrestricted egress, or unbounded resources;
replay and mutation fail closed; multipath copies use distinct outer bytes and
apply once; privacy floors never downgrade; failover reports honest state; and
revoking every closed-platform adapter leaves the core usable. Network and
device tests, not state-machine tests alone, are required.
