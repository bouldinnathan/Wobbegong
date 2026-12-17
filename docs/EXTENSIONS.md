# Extensions, bots, and webhooks

This is the maintained security specification for Wobbegong extensions and
external integrations. Nothing described here is implemented: the repository
has no extension manifest schema, OpenAPI/AsyncAPI/WIT contract, component
runtime, registry, package verifier, bot API, webhook service, SDK, simulator,
or conformance fixture. These requirements define the boundary that future
work must satisfy; they are not a support claim.

## Trust classes

Every integration declares exactly one primary trust class. Combining classes
requires distinct processes, credentials, manifests, consent, and audit
records rather than an implicit privilege union.

1. **Remote bot or service identity.** Connects through public APIs, is visibly
   present wherever it receives data, and sees only explicitly granted fields.
   Wobbegong controls its API/token boundary, not its internal code or deletion.
2. **Server integration.** Runs beside a homeserver with server-scoped
   capabilities. Proximity never grants endpoint plaintext, MLS secrets,
   identity keys, administrator power, or unrestricted database access.
3. **Client extension.** Runs locally in a denied-by-default component sandbox
   and may request narrowly scoped user/device capabilities. It is not loaded as
   arbitrary native code into the secure core.
4. **Carrier adapter.** Sends and receives opaque Wobbegong envelopes through
   an external path. It never receives content plaintext, room keys, filenames,
   or a general network/keystore handle. Its rules are maintained in
   [`TRANSPORTS.md`](TRANSPORTS.md).
5. **Importer, exporter, or publishing endpoint.** May receive specifically
   selected plaintext at an authorized endpoint after showing the source,
   destination, fields, recipients, purpose, retention, and reversibility. It
   has no ambient history and never silently becomes a continuous bridge. Its
   import rules are maintained in [`IMPORTS.md`](IMPORTS.md).

A native-plaintext compatibility bridge is outside the secure core and cannot
be labeled as preserving Wobbegong confidentiality. Official clients fail
closed rather than sending conversation plaintext to a carrier that accepts
only native platform content.

## Confidentiality participation

A command-only bot does not join the room MLS group or receive its general
secret. An authorized client encrypts the invocation and explicitly granted
fields to the bot's scoped service key; the bot signs its result, which an
authorized client or constrained broker may post. This flow requires a reviewed
protocol and is not implemented.

A service that needs continuous room plaintext is a conspicuous decrypting
cryptographic participant, not an ordinary bot scope. Adding it proposes a new
room confidentiality policy and key epoch. In a `Restricted E2EE` room, no
client releases keys or sends under that epoch until every retained member has
explicitly accepted, or a previously accepted signed room policy authorizes
that exact service identity, operator, and purpose. Offline absence is not
consent. New members see the complete decrypting roster; history requires a
separate authorized share. Nonconsenting members are not silently included in
the new epoch.

## Versioned manifest

Every package or remote service publishes a canonical, signed manifest. The
future schema identifier starts at `org.wobbegong.extension/v1`; changing its
wire meaning requires version negotiation and an ADR, not an in-place edit.
Unknown required fields, versions, kinds, permission values, or signature
algorithms fail closed.

The manifest contains at least:

- stable reverse-domain extension ID, semantic version, kind, display name,
  description, accountable operator, and support/security contact;
- publisher signing identity, source repository, license, artifact digest,
  signature, SBOM digest, build provenance/attestation, and reproducibility
  claim with its verifier;
- minimum/maximum compatible API, event, WIT, and manifest versions plus
  deprecation horizon;
- requested rooms, event types, fields, actions, plaintext class, network
  destinations, secrets, sandbox storage, UI surfaces, device capabilities,
  and duration;
- CPU, memory, storage, event, request, response, concurrency, wall-time, and
  outbound-byte budgets;
- data destination, recipient/operator set, retention, deletion route,
  logging/telemetry, backup, subprocess, external-model, and subprocessor
  declarations;
- update channel, permission-diff behavior, revocation endpoint, emergency
  stop behavior, rollback compatibility, and retained-state migration; and
- package/remote-service trust label such as `self-signed`,
  `community-reviewed`, or `reproducibly-verified`, with evidence rather than
  marketing text.

The manifest describes requested authority; it grants none by itself. A remote
publisher's source, SBOM, retention, internal egress, and running-code claims
remain declarations unless a separately reviewed attestation verifies the
specific property. Never label unverifiable remote execution reproducible.

## Permission and authorization model

Authorization is default deny and intersects all applicable constraints:

```text
manifest maximum
  ∩ registry/operator policy
  ∩ admin installation grant
  ∩ room policy and decrypting-roster consent
  ∩ user/device grant
  ∩ current token/session limits
  ∩ runtime resource and egress policy
```

An admin may make an extension available but cannot consent for a user to
disclose private content. Room approval does not grant another room, and a
user grant does not bypass a room deny. Server integrations cannot inherit the
privilege of the administrator who installed them. Every decision retains an
evaluation trace that powers `Why allowed/denied?`, `view as bot`, dry-run, and
audit views.

Scopes are structured, not free-form strings. At minimum they bind:

- selected rooms or explicit installation-time room selection;
- readable event types and exact readable fields;
- writable actions and destination surfaces;
- plaintext class: none, invocations only, selected fields, selected items, or
  conspicuous continuous participant;
- network egress as exact scheme/host/port or broker operation, with DNS and
  redirect policy;
- secret broker operation and audience, never raw general keystore access;
- storage namespace, bytes, object count, retention, and purge authority;
- UI surface and user-presence requirement; and
- activation, expiry, pause, revocation, and maximum offline validity.

No update expands a room, event, field, action, plaintext, egress, secret,
storage, resource, UI, retention, or duration scope without a plain-language
permission diff and fresh approval from every authority whose disclosure or
policy changes.

## API and event contracts

Future public interfaces publish OpenAPI 3.1 for request/response operations,
AsyncAPI or an equally precise event contract, and WIT interfaces for local
components. They use semantic versioning, declared compatibility windows,
structured errors, quota discovery, pagination/cursors, idempotency guidance,
and deprecation notices. Generated SDKs and examples never replace the
normative schemas and conformance vectors.

Event delivery exposes a room-scoped pseudonym and room-scoped event ID only
when required. It never supplies a global cross-room user, event, message,
contact, or content identifier by default. Each subscription binds room,
event/field selection, initial cursor, ordering scope, maximum backlog,
expiry, and behavior after retention gaps. Delivery is at-least-once with
bounded retries unless a future contract says otherwise; consumers must be
idempotent, and no API claims exactly-once network delivery.

Remote calls and callbacks have bounded request/response bodies, deadlines,
redirect rules, compression expansion, concurrency, and retry budgets. A
failed extension cannot block membership/key control, safety actions, message
persistence, or client shutdown. Dead-letter inspection exposes only the
minimum authorized fields and follows the original retention limit.

### Developer ecosystem targets

The first-party integration target includes GitHub, GitLab, Forgejo, and CI
alerts through official APIs or authenticated webhooks. Issue and pull-request
cards, commit/diff previews, release notifications, and code-review links use
the same public manifest, authorization, event, secret, provenance, retention,
and failure contracts as third-party extensions. “First-party” does not grant
ambient room access or imply that an adapter, provider approval, or credential
exists today.

When the protocol stabilizes, generated SDKs and maintained examples target
Rust, TypeScript, Go, Python, Kotlin, and Swift; Unity, Unreal, and Godot
adapters remain later compatibility targets. Each generated surface pins its
schema/profile version and conformance vectors. A language binding, example,
CLI, or TUI is not an independent authorization or cryptographic implementation
and cannot claim support before its release gates pass.

## Bots and webhooks

Bots are visible identities with an operator, trust class, active scopes,
retention, and current status. Zero ambient room data is the default. Command
registration does not grant message history; installation does not grant
admin/moderation authority; and a bot's post is attributed to the bot rather
than forged as the invoking user.

Outbound webhook deliveries require:

- a versioned canonical body, signature, timestamp, event ID, and audience;
- constant-time signature verification and a bounded replay window;
- secret rotation with overlap/fencing rules and immediate revocation;
- bounded exponential backoff with jitter, total retry horizon, timeout,
  response-size cap, redirect deny/allow policy, and dead-letter state;
- documented idempotency handling; and
- SSRF-safe egress that resolves and validates every destination/redirect,
  blocks local/LAN/metadata destinations unless deliberately approved, and
  rechecks DNS changes.

Inbound Git, CI, and provider hooks use an isolated webhook identity, verified
signature or rotated secret, timestamp/replay checks, strict schema,
sanitization, source label, bounded payload, and `allowed_mentions = none` by
default. Inbound content is untrusted data and cannot carry scopes, override
room permissions, select secrets, or inherit the configurer's authority.

## Secrets and authentication

Extensions receive a brokered operation or audience-bound short-lived secret,
not a raw password, root token, device key, room key, or general keystore
handle. Secrets are isolated by extension ID, publisher, installation, user,
room where applicable, purpose, destination, and epoch. They are never logged,
included in crash reports, exported with room data, federated, exposed to UI
templates, or readable by another extension.

External OAuth uses current OAuth security practice: system-browser
authorization, PKCE for public clients, exact redirect URIs, state/nonce,
least-privilege scopes, sender-constrained tokens where justified, short
lifetimes, rotation, one-click revocation, and a plain-language action preview.
Server-confidential client secrets and inbound webhook credentials remain in
an operator secret manager. Tokens are not embedded in desktop/mobile builds.

## Local WASM sandbox

Arbitrary native plugins do not load into the client or homeserver secure core
by default. The intended local model is the WebAssembly Component Model/WASI
behind a denied-by-default host interface. A signature authorizes a candidate
artifact; it does not prove that the code is safe.

The runtime must enforce:

- fixed maximum linear memory, table/resources, stack where controllable,
  instances, threads/tasks, CPU/fuel, wall time, and call depth;
- no filesystem except a sandbox-owned namespace with byte/object/retention
  quotas and deterministic purge;
- no sockets, DNS, clocks, randomness, environment, process creation, devices,
  clipboard, screen, microphone, camera, accessibility, or GPU unless an exact
  reviewed capability is granted;
- outbound network only through a host broker that enforces the manifest's
  destination, request, byte, redirect, and privacy policy;
- secrets only through audience/purpose-bound broker calls;
- versioned host calls with size/work limits, cancellation, structured errors,
  and no plaintext beyond approved fields;
- crash containment, pause, termination, state migration, uninstall cleanup,
  and emergency revocation within a published tested deadline; and
- separate instances and storage for mutually untrusted extensions.

Once authorized egress transmits data, the sandbox cannot enforce downstream
retention or deletion. The install and invocation UI must state that boundary.
No WASM runtime or host interface is selected or implemented yet.

## Registry, package, provenance, and updates

Wobbegong permits multiple registries and explicit-risk sideloading; no
project-operated registry is required for identity, startup, or revocation.
Registries distribute signed metadata and artifacts but do not become room or
publisher authority. Clients verify the manifest, artifact digest, publisher
signature, compatibility, package signature, transparency/provenance evidence,
and current local policy before installation.

Registry metadata distinguishes publisher-signed facts, registry review,
community review, reproducible-build verification, security advisories,
revocation, and local operator decisions. Popularity, downloads, payment,
token balance, node count, or registry placement grants no trust or permission.

Updates are staged and fail closed. The client shows version and permission
diffs, verifies state-schema compatibility, preserves a tested rollback path,
and never auto-approves expanded authority. Publisher-key rotation descends
from the old key or a predeclared recovery policy. Revoked, compromised,
malformed, incompatible, or provenance-mismatched versions stop new work;
existing work is cancelled or drained under the declared deadline without
silently deleting user-owned data. Audit history records install, grants,
updates, pauses, failures, rollback, revocation, and uninstall.

## Bad-bot and compromised-integration controls

Abuse defenses are part of the API contract:

- zero ambient data and least-privilege, expiring scopes;
- per extension, publisher, token, device, apparent operator, IP, user, room,
  server, and federation-peer rate/resource limits without treating a shared
  network as proof of one attacker;
- new-identity probation, message requests, slow/raid modes, bounded invite
  use, and invite codes permanently bound to the signed community identity;
- passkeys and token-bound sessions where supported, short-lived tokens, and
  one-click session revocation;
- safe URL display, Unicode/confusable handling, suspicious-domain isolation,
  and link/file quarantine;
- report clustering and coordinated-report analysis, while raw report count
  never causes an irreversible ban;
- attributable, bounded, reversible, and reviewable bot moderation actions;
- signature/provenance verification, pinning, rollback, revocation, registry-
  compromise simulation, and permission re-consent after relevant changes;
- no reward, rate-limit bypass, identity standing, moderation weight, or
  governance power from bot traffic or installed-count claims; and
- for AI-labelled bots, all room/retrieved content is untrusted data, tool use
  remains capability-bound, secrets stay brokered, retrieved instructions
  cannot expand scopes, external-model disclosure is explicit, and outputs are
  not trusted merely because a model produced them.

Proof of work may be offered only as bounded optional abuse friction. It is
not currency, identity, reputation, or a universal requirement, and it may not
consume protected client resources without consent.

## Privacy, metadata, and observability

Before approval, the UI states who operates the extension; what exact fields
it reads/writes; whether it decrypts; destination hosts and jurisdictions;
retention, logging, telemetry, backup, and subprocess claims; user/room scope;
and how to pause, revoke, purge, appeal, or contact the operator. Badges show
bot, decrypting endpoint, carrier, importer, and publishing state wherever the
data flow affects a user.

Audit and health records use room-scoped or installation-local identifiers.
They exclude conversation plaintext, keys, secret values, stable cross-room
user/event identifiers, filenames, imported content, and raw prompt/context by
default. Metrics expose grants, calls, failures, latency, queue depth, bytes,
resource use, rate-limit state, last success, current version, provenance and
revocation status, but not semantic content.

The privacy boundary differs by trust class: a local sandbox can enforce its
host-call and egress limits; a remote service can be constrained only at the
API/token boundary; a carrier sees transport metadata; and an importer sees
only deliberately selected local plaintext. Labels must not collapse these
differences.

## Resource limits and lifecycle

Every extension has hard ceilings for retained events, queued callbacks,
request and response bytes, decompression, parser work, CPU/fuel, wall time,
memory, storage bytes and objects, concurrent calls, external requests,
outbound bytes, retries, logs, audit records, and dead letters. Admission
reserves worst-case work before accepting an action that can trigger network,
storage, fanout, parsing, or downstream APIs. Expiry/cancellation releases only
unused capacity; repeated failure opens a circuit breaker and never creates an
unbounded retry storm.

Pause rejects new invocations and stops or checkpoints active work within the
published deadline. Revocation fences credentials and subscriptions before
new delivery. Uninstall purges eligible sandbox state and reports external or
retained copies as unknown rather than erased. Extension failure never blocks
protected control, audio, text, export, local history, moderation safety paths,
or client startup.

## Test and release gates

No extension feature may be called supported until tests establish that:

- unknown/malformed manifests, signatures, versions, scopes, packages,
  provenance, and state migrations fail closed before code runs;
- permission composition, field filtering, room isolation, expiry, revocation,
  update re-consent, last-owner protection, and evaluation explanations match
  conformance vectors;
- malicious components cannot escape memory/filesystem/network/secret/device
  boundaries or exhaust any resource dimension;
- webhook replay, signature confusion, redirect/DNS rebinding, SSRF, oversized
  payloads, retry storms, response bombs, and secret rotation are bounded;
- command-only bots receive no ambient room plaintext and decrypting services
  cannot join an epoch without the required consent;
- inbound content, prompt injection, retrieved text, or provider payloads
  cannot expand tools, permissions, secrets, destinations, or moderation
  authority;
- registry/publisher compromise, malicious updates, key rotation, rollback,
  revocation, pause, crash, and uninstall preserve the documented state and
  audit trail;
- packet captures, logs, metrics, crash reports, exports, and other extensions
  contain no unauthorized plaintext, key, secret, filename, or stable cross-
  room identifier; and
- disabling every extension, registry, remote service, and closed-platform
  connector leaves core identity, local data, messaging, export, and supported
  native paths usable.

Independent review is required before a sandbox or decrypting-service profile
is promoted. The current repository has no executable test satisfying these
gates.

## Moratoria

Extensions preserve both active moratoria:

- The **crypto-economic moratorium** forbids live tokens, wallets, rewards,
  auctions, validator services, bridges, cash paths, or value-bearing extension
  payments. Extension activity, downloads, reports, signatures, or validation
  do not earn capacity value or governance weight.
- The **workload-safety moratorium** forbids using an extension, webhook,
  carrier, importer, WASM component, or bot to accept external anonymous jobs,
  requester-supplied or arbitrary code, private AI work, or training/fine-
  tuning. The proposed extension sandbox is not the cooperative-compute runner
  and cannot bypass its separate runtime-policy review.

Implementing or approving one extension feature does not lift either gate, and
lifting one moratorium would not lift the other.
