# Client command, view and response ownership contract

## Current contract scope — 2026-10-25

The bounded proposal covers **37 command shapes and 32 view families**, including
30 ordinary views and two observation-update views. The authoritative allocations
are the [command catalogue](secure-client-command-catalogue.v1.json),
[response catalogue](secure-client-response-catalogue.v1.json), and their
[command](schemas/secure-client-v1/README.md) and
[response](schemas/secure-client-response-v1/README.md) schemas. The family table
below maps every allocated command to its inputs and minimal output.

Three implementation levels remain distinct:

- The existing `ClientCoreApi` logical API 1.0 is synthetic. Its
  `create_synthetic_profile`, `unlock_profile`, `lock_profile`, composer and
  diagnostics methods operate on synthetic state; they do not create real
  identities or authorize encrypted messages.
- The opt-in `command-contract-evidence` and `response-contract-evidence`
  features implement the bounded untrusted syntax. Separate nondefault Rust
  core/native owners implement selected operations and lifetime checks. The
  catalogue's `native_support` field describes evidence support, not permission
  to dispatch a command or a guarantee that its full GUI flow is accepted.
- The candidate catalogue remains `runtime_exposed: false`, with every command
  `available: false`; the codec's `SECURE_CLIENT_RUNTIME_ENABLED` remains false.
  This document does not freeze or expose the proposed secure `ClientCoreApiV1`.
  The shared candidate trace and integration acceptance belong to the remaining
  Step 09 work.

The maximum command/response record is 65,536 bytes, draft text 8,192 bytes,
query 256 bytes, external-action candidate 2,048 bytes, invite and recovery offer
512 bytes each, and ordinary page 64 items. Canonical contact-history ingress is
at most 144 KiB, in chunks no larger than 32 KiB; it is not arbitrary file import.
A contact-invitation file is bounded by its 20-byte envelope, 512-byte invite and
144-KiB history, and is read in at most 32-KiB chunks. Recovery selection is capped
at 32 conversations. Per attachment, at most eight pending requests, eight views,
four intents and two subscriptions fit within 1 MiB retained storage; the shared
ceiling is 4 MiB. The catalogues and codecs retain their exact per-field and
cross-field constraints. These ceilings grant no storage, parsing, crypto or
operation authority by themselves.

Input reference bytes are untrusted selectors. The Rust core resolves the exact
current profile/session/resource, checks scope and authorization again, and
returns only the declared bounded view. Neither a selected UI row nor decoded
reference grants authority. Recovery/deletion/revocation confirmation refers to
a previously prepared immutable intent; the shell never supplies private keys.
The detailed [admission](SECURE_CLIENT_ADMISSION_CONTRACT.md),
[response ownership](SECURE_CLIENT_RESPONSE_CONTRACT.md) and
[lifecycle](CLIENT_LIFECYCLE_VIEW_CONTRACT.md) contracts define the separate
request/confirmation/observation lifetimes. Earlier dated notes below preserve
historical scope; their older allocation counts do not override this snapshot.

## Historical proposal and implementation notes

Status: **proposed full Step 09 contract**, with one implemented synthetic
response-ownership fixture, 2026-09-07. This is not a frozen `ClientCoreApiV1`,
production enablement, a selected GUI framework, or a secure IPC implementation.
[ADR 0013](adrs/0013-linux-desktop-client-and-ffi-strategy.md) and the
[ordered runbook](IMPLEMENTATION_STEPS.md#09--freeze-the-clientcore-commands-and-views)
govern integration. Steps 03/04 review and native acceptance remain open;
Step 05 authenticated incoming-message transactions remain disabled.

The [2026-09-10 secure admission refinement](SECURE_CLIENT_ADMISSION_CONTRACT.md)
has a new [2026-10-12 contact-recovery allocation](SECURE_CLIENT_ADMISSION_CONTRACT.md):
the current candidate has 33 commands and 30 view families. Listing historical
contact operations, preparing an exact pending-operation preview, and confirming
abandonment have distinct shapes. A kind-14 operation reference is separate from a
send or verified contact. Abandonment requires fresh authentication and confirmation;
its historical outcome supplies neither a current pin nor old-ceremony replay.
The syntax is implemented; resource admission and native/GUI publication remain open.
The earlier dated design and integration evidence below remain historical context.

The [2026-09-10 secure admission refinement](SECURE_CLIENT_ADMISSION_CONTRACT.md)
introduced the candidate catalogue, now 27 commands, trusted profile-selection and
encrypted peer-admission requirements, and separate fresh-authentication and
target-confirmation contracts. It maps actual native methods without treating
custody revalidation as human authentication. Its offline validator checks
documentation only; all secure client commands remain unavailable. No stable
wire, provider, native bridge or completed Step 09 is implied.

The subsequent [command-only codec](../crates/secure-client-contract/README.md)
adds an opt-in, dependency-free request grammar under a separate domain. All 27
shapes remain untrusted and unavailable for dispatch. Resource owners,
encrypted peer admission and fresh authentication remain unimplemented.

The [response/resource refinement](SECURE_CLIENT_RESPONSE_CONTRACT.md) specifies
all 27 mappings, 24 ordinary plus two observation view shapes, distinct
request/view/resource owners, terminal retirement and five controls. Separate
experimental [response/control/hello syntax](schemas/secure-client-response-v1/README.md)
now exists, but supplies no resource owner, admission, runtime implementation
or new command-v1 opcode. It also identifies
the missing contact/device/durable-operation enumeration required after restart.

## Boundaries that already exist

| Surface | Implemented scope | Not supplied by that surface |
| --- | --- | --- |
| `ClientCoreApi` 1.0 | Bounded synthetic profiles, sessions, rooms, composer metadata, requests, diagnostics and inert external actions | Real identity, message body, key, file access, transport or native unlock |
| Stdio v1/v2/v3 | Separately frozen strict framed synthetic commands, sequential request IDs and bounded replies | Asynchronous events, authenticated secure IPC or this new owner model |
| `GuiTestApiV1` | Source-only automation of existing web, GTK and Qt/QML controls over inherited pipes | Production switch, arbitrary evaluation, privileged operation or future-platform coverage |
| Native lifecycle subscriptions | Feature-only content-free invalidations and terminal closure | Authorization, response ownership, rendering or event history |
| `response-lifetime-evidence` | New opt-in Rust-only synthetic request-view owner/lease model | Changes to any existing version, OS clock, background work or an integrated GUI bridge |
| `command-contract-evidence` | Separate bounded canonical request codec; borrowed inputs and caller-owned output | Responses, reference issuance, authorization, replay admission, dispatch or IPC encryption |
| `response-contract-evidence` | Separate bounded response/control/hello syntax, including observation updates | Negotiation execution, resource owners, authentication, verified outcomes, native dispatch or renderer clearing |

The stdio host now has a separate feature-only
[v4 projection](../crates/client-core-stdio-host/README.md#feature-only-version-4-response-ownership)
of capture/consume/release/invalidation for the current synthetic attachment.
It adds connection-local references and invalidation generations without changing
v1/v2/v3. Its deterministic command clock is not real elapsed time, and its
sequential shared trace is not a native subscription join or actual GUI callback
owner. The proposed full command catalogue and secure integration remain open.

The existing [GTK v3 window](../clients/linux-gtk4-spike/README.md#atomic-worker-publication-and-callback-ownership)
now stages worker state privately and binds dispatch plus main-thread publication
to one controller-local callback ticket/epoch. Lock/close and terminal failures
discard pending publication; old completions cannot overwrite new state. This
is a real candidate's synthetic UI boundary, not a native join.
A separate [testing-only GTK v4 adapter](../testing/gui_api/README.md#separate-gtk-v4-response-owner-experiment)
now validates the generation/command-clock contract and routes attachment
refresh through capture/consume with one overall pipe timeout. The callback
owner still guards publication; a consumed core view is not permanently current.
Normal GTK remains v3. Other candidates and native invalidation-driven rendering
remain unimplemented. Already-running core work is not rolled back.

The normal GTK candidate also has a [responsive local Lock fallback](../clients/linux-gtk4-spike/README.md#responsive-local-lock-during-pending-work)
while work is pending: it ends the local session, clears mounted/published views
and requests once-only cleanup off the normal GUI path. This is deliberately
terminal and unacknowledged, not another concurrent stdio command or native lock.
Idle locking remains the existing acknowledged path; real lifecycle joining is
still absent.

The plaintext web prototype stays numeric-IPv4-loopback-only. Synthetic/native
evidence is not connected to it. Normal GUI launchers and package payloads
exclude the separate [GUI test harness](../testing/gui_api/README.md); there is
no production preference, URL, environment override or flag that turns it on.
New platform interfaces need their own source-only adapter, normal-handler
round trips and package-exclusion checks. Capability discovery must describe
only implemented controls. No arbitrary script, filesystem or crypto hook is
added for automation. The current adapters are not general developer/bot APIs.

## Proposed command and minimal-view catalogue

Names below are allocated experimental syntax, not callable methods on the
synthetic `ClientCoreApi`. All are proposed secure runtime operations with
production dispatch unavailable. Feature-only native/core evidence is described
by the admission contract and catalogue; it does not imply an accepted GUI join.
Do not add these commands to frozen stdio v1/v2/v3.

| Command family | Bounded core input and authority | Minimal view |
| --- | --- | --- |
| `ListProfiles` / `SelectProfile` | Empty query or issued profile reference; trusted fixed registry and current attachment | Profile list or content-free lifecycle |
| `CreateIdentity` / `ResumeInitialization` | Empty arguments; core-owned selected slot and explicit create/resume intent, never a caller path or secret | Initialization, pending/reconciliation or refusal |
| `Unlock` / `Lock` | Empty arguments; current selected profile and required fresh core-owned authentication; Lock revokes local authority | Lifecycle or lock status |
| `ObserveLifecycle` / `Detach` | Empty arguments; bound attachment and capped subscription | Lifecycle subscription or detached terminal state |
| `VerifyContact` / `ConfirmContact` | Bounded contact candidate, then exact issued intent and trusted key-comparison confirmation | Unconfirmed comparison, then verified contact reference |
| `ListConversations` / `SelectConversation` | Bounded catalogue query or current contact reference | Conversation list or selected conversation |
| `ReadPage` / `Search` | Scoped page selection or bounded query/cursor; current authorization | Message/search page with bounded opaque continuation |
| `PrepareDraft` / `SendDm` | Bounded literal draft, then exact draft reference; core validates recipient and send authority | Draft preview or operation reference |
| `ObserveDelivery` / `CancelPending` / `Retry` | Operation reference for observation/retry; live request reference for cancellation; exact retained outcome and applicability checked by core | Delivery subscription, cancellation or operation; queue/carrier/recipient-ACK/uncertainty remain distinct |
| `RegisterRecoveryCandidate` | Bounded opaque recovery offer; current core ownership and validation, no shell decryption key | Recovery-candidate reference |
| `PrepareRecovery` / `ConfirmRecovery` | Bounded selected history and candidate, then exact confirmed intent; source-device authorization | Recovery preview or outcome; no private-key export |
| `PrepareRevocation` / `RevokeDevice` | Current device reference, then immutable intent with fresh authorization and commit recheck | Revocation preview or local outcome, not remote erasure |
| `PrepareDeletion` / `DeleteOwned` | Current owned-event reference, then exact confirmed intent and capability/signature checks | Deletion preview or outcome, distinguishing local action from remote-copy status |
| `ExportDiagnostics` | Empty arguments under explicit core-approved export policy | Bounded redacted diagnostics; no paths, keys or message contents |
| `OpenExternalAction` | Bounded inert candidate with current core reauthorization | Inert navigation or refusal; no evaluation or automatic provider contact |
| `BeginHistoryImport` / `AppendHistoryImport` / `FinishHistoryImport` | Declared bounded length, exact owned history reference/offset/chunk, then completion | History-ingress state; parsed history remains untrusted until authenticated |
| `ListContactOperations` / `PrepareContactAbandonment` / `AbandonContactOperation` | Bounded historical-operation query, exact operation reference, then fresh confirmed intent | Operation list, abandonment preview or outcome; historical output is not a current contact pin |
| `IssueContactInvitation` / `ReadContactInvitation` / `ReleaseContactInvitation` | Fixed direction, issued invitation reference and bounded offset, or exact release reference | Bounded invitation descriptor/chunk/release state; no new authority from sharing it |

The synthetic API has existing analogues for profiles, lifecycle, room/page/search,
composer metadata, diagnostics and inert navigation. Real contact verification,
DM sending, recovery, revocation and owned deletion are not synthetic API calls.
Their request/response syntax is implemented separately; internal evidence owners
and their tests must not be advertised as public production methods.

File/meme transfer, calls, capture, general imports, YouTube and third-party bots
follow their later runbook stages. Bounded canonical contact-history ingress is
the only import family allocated here. No command admits arbitrary storage paths,
plaintext carrier payloads, plugins, ambient browser credentials or compute jobs.
Future file selection requires a reviewed scoped resource handle. Bot/import
authorization remains separate from source-only GUI automation.

## Proposed ownership and dispatch rules

1. The core owns identity, authorization, cryptography, persistence and commit
   decisions. Shell lock state, response ID, lifecycle sequence, test flag and
   response lease are **never authority**. Reauthorize on operation entry and
   immediately before effects; validate response scope at acceptance separately.
2. Every shell/core attachment gets a new owner incarnation. Request numbers
   are monotonic within that attachment and never reused there. A restarted
   host with request number one must not match an old attachment. These local
   identifiers are not message IDs, receipts or globally persistent IDs.
3. Bind each request to its owner, session/profile generation, projection
   generation, operation and relevant core authorization generation. Bind
   responses to that exact request. Navigation/replacement invalidates the
   affected projection; lock/disconnect invalidates all sensitive projections.
   Reject cross-owner, stale and duplicate consumption before rendering.
4. Every [lifecycle view](CLIENT_LIFECYCLE_VIEW_CONTRACT.md) invalidates previous
   views, including repeated `Unlocked` and coalesced lock/unlock observations.
   Clear draft/search/page/attachment, notifications and accessibility caches
   before requesting replacements. Disconnect, malformed event, local timeout
   or owner loss also clears/detaches. Consumer sequence is not a core epoch.
5. Use a core-owned monotonic clock for real deadlines. Reject overflow,
   regression and unreasonable windows before admitting work. A request
   deadline bounds work; a response lifetime independently bounds retention.
   An expired-work terminal result can still be shown with a fresh short view
   lifetime. A frontend timestamp must never extend real authority.
6. Admit bounded requests and response slots before allocation/work. Initial
   synthetic bounds are 64 retained request/replay records per session, eight
   outstanding views per owner, five seconds per captured view, 64 items per
   page and 64 KiB per existing stdio frame. These are fixture/projection bounds,
   not permission to enlarge any registered secure wire bound. Coalesce progress
   and lifecycle state; do not queue an unbounded history for a slow shell.
   The real bridge also needs a total owner/connection and byte budget.
7. Install one terminal operation outcome. Reading the same terminal snapshot
   is idempotent and does not execute it again. Cancellation is not rollback:
   core reports not-applied, committed or indeterminate as appropriate; retries
   must reconcile persistent state, not invent a new send after a lost reply.
   If a channel dies, delivery of a final reply is not guaranteed. Never claim
   exactly-once transport delivery from the fixture's single terminal record.
8. Use closed errors without raw backend text or user payload. Distinguish
   invalid/version/limit, stale/closed, locked/unavailable/fenced, authorization,
   expired/cancelled and uncertain-commit outcomes. A malformed framing/schema
   record terminates and clears a future secure connection; modeled business
   refusal need not. No automatic insecure downgrade or plaintext fallback.
9. Across a future hostile or independently upgradeable shell boundary, use
   bounded authenticated IPC with explicit peer/lifetime binding as ADR 0013
   requires. Inherited stdio in a synthetic test is not that authentication.
   Never put capabilities in argv, URLs, logs, discovery or environment. No
   stable Rust/foreign memory layout, unsafe callback or framework object is
   implied by this document.

## Request lifetime and terminal-result contract — 2026-10-25

This summary connects the Step 09 lifetime requirements to the detailed
[response contract](SECURE_CLIENT_RESPONSE_CONTRACT.md). It specifies the secure
candidate protocol; the synthetic owner described below exercises only its
explicit fixture subset. Syntax acceptance alone implements none of these owners.

| Requirement | Required behavior | Detailed contract |
| --- | --- | --- |
| Request IDs | Exact-next nonzero command numbers within one fresh attachment; never reuse after terminal acknowledgment. Controls have a separate exact-next sequence. Core-issued references bind exact owner/type/generation; guessed bytes are not issuance. Exhaustion closes rather than wraps. | Response sections 1, 2 and 7 |
| Lifetime and ownership | Keep request record, one-use view, and resource/observation owners distinct. Resolve exact current profile, scope, authorization, snapshot and original clocks on use. Lock, replacement and disconnect invalidate sensitive views. | Response sections 1, 3 and 5 |
| Deadlines | Work, response capture, draft/intent and control deadlines are distinct and never renewed by polling, ceremony, queueing, receipt or retry. Reject clock regression/overflow. Client view expiry starts at local consume start plus the returned remaining budget, not reply arrival. | Response sections 3 and 5; admission clock limits |
| Cancellation | `CancelPending` uses an issued live request reference. It requests cancellation, not rollback; it neither deletes a durable operation nor stops an already-installed observation. Preserve committed or indeterminate effects and reconcile before replacing an uncertain effect. | Response sections 2, 4 and 6 |
| Backpressure | Reserve request/replay metadata, pending slots, bytes, references and worst-case output before work. Never evict an unacknowledged live request for space. Coalesce progress; reserve the independent control path, including an invalidation slot, so full data output cannot prevent release/stop. Failure to make bounded control progress closes the attachment. | Response sections 2, 4, 5 and 7 |
| Error codes | Use the closed refusal set below, not backend strings or payloads. Malformed/replayed/gapped protocol records close; a valid unadmitted request may receive a bounded rejection only before effect-capable admission. Refusal and effect disposition are separate facts. | Response section 2 and response catalogue |
| Subscription cleanup | Installation is a bounded request; the consumed subscription has its own owner and sequence. Discarding or expiring an unconsumed install view stops it. Stop releases retained update state and emits at most one bounded end notice, without an acknowledgment loop. Owner loss and sequence exhaustion end it. | Response section 4 |
| One terminal result | An admitted request has one immutable terminal outcome. Its pending slot ends at completion; its replay/terminal record remains until exact acknowledgment or attachment destruction. Re-reading a terminal snapshot does not repeat the effect. Connection failure can prevent delivery; this is not exactly-once transport. | Response section 2 |
| Terminal and resource retirement | `AcknowledgeTerminal(request-ref, terminal-token)` retires that request and unconsumed views, preserving the high-water mark and durable operation. `ReleaseView`, `StopObservation` and `ReleaseResource` retire their own distinct objects. None grants authorization or means recipient message ACK, durable storage, rendering success or native cleanup. | Response sections 2, 4, 5 and 7 |

The closed refusal codes are `Unsupported`, `Invalid`, `Limit`, `Busy`, `Stale`,
`Closed`, `Locked`, `Unavailable`, `Fenced`, `NotAuthorized`, `Expired`,
`Cancelled` and `Indeterminate`. A terminal outcome separately carries
`NotApplicable`, `NotApplied`, `Committed` or `Indeterminate` as its effect
disposition. Timeout, dropped future, transport loss and cancellation are never
by themselves evidence of `NotApplied`. `RequestRejected` is legal only before
admission and therefore claims no effects from that request; it is not a second
terminal response for already-admitted work.

`ConsumeView(view-token)` makes one checked consumption attempt against the
exact published view. A matching expired or refused view is retired; a foreign
reference cannot consume another owner's view. Returning a snapshot does not
keep it authorized through a later queued callback: the original publication
and lifetime checks still apply.

Acknowledging an installation request does not unsubscribe. Lifecycle observations
may remain active while locked because they are content-free and bound to the
same profile lease; delivery observations require current unlocked authorization.
Neither observation renews idle authorization. `StopObservation` attempts one
`ObservationEnded` and no extra Applied control receipt. Superseded update views
are retired, not accumulated for a slow consumer. A stopped/disconnected client
clears its own view even when the final notice cannot be delivered.

The catalogues retain the concrete ceilings: 64 request records, eight pending
requests, eight views, four intents and two observations per attachment; response
age at most five seconds, draft/confirmation at most 60 seconds and ordinary work
at most 30 seconds. Four independent control records allow at most 1,024 encoded
bytes each and 8,192 retained bytes total within the existing application budget;
one slot is reserved for invalidation. Control progress is bounded by five
seconds. Separately bounded authentication stages do not reset the original
operation or intent clocks. These are maxima; the earliest applicable original
lifetime still wins.

The synthetic `response-lifetime-evidence` owner uses caller-supplied fixture
time and explicit cleanup; it does not install a production timer, asynchronous
transport, authentication or observation bridge. Its tests cover request/view
incarnations, duplicate terminal reads, capacity, stale leases, cancellation,
expiry and invalidation. Actual secure control transport and each GUI candidate's
publication/clearing trace remain separately verified work under Step 09.

## Implemented synthetic response-owner seam

Compile explicitly with `response-lifetime-evidence` in `wobbegong-client-core-api`.
The normal/default crate does not compile this module. No dependency is added.

`ClientCoreApi::request_view_owner_v1(session)` creates a non-cloneable
`RequestViewOwnerV1` bound to that core instance and session. `capture(&core,
request, now_ms)` validates the existing request and retains one fixed synthetic
snapshot, returning a non-cloneable `RequestViewLeaseV1` with no view payload.
Neither owner nor lease exposes its identity/generation in Debug output.

`consume(&core, lease, now_ms)` checks ownership, removes that one entry,
revalidates the current core session/unlock/request and compares its snapshot.
Late progress, cancellation and consumed retry state are rejected. Matching
leases are removed even when expired or subsequently rejected; foreign core
or foreign/stale lease rejection cannot consume another entry. `release(lease)`
discards without projecting; `invalidate()` clears the bounded table and advances
its generation even if core state did not change. `close()` is permanent and
idempotent. Exhausted ownership counters close/refuse rather than wrap.

Dropping a lease alone does not reclaim its entry: explicit release,
invalidation, close or owner drop does. The table remains capped at eight, so
abandoned tickets cause bounded backpressure, not unlimited retention. No timer
or background task is started; expired entries are reclaimed by those same
operations. Many owner objects consume caller-owned memory; this fixture does
not enforce a production-wide connection quota.

```text
owner = core.request_view_owner_v1(current_session)
lease = owner.capture(core, synthetic_request, fixture_now)
# Simulated delayed delivery:
snapshot = owner.consume(core, lease, later_fixture_now)
# On every lifecycle notification, projection replacement or local failure:
owner.invalidate()
clear_all_older_shell_owned_views()  # consumer responsibility, not implemented
# On disconnect:
owner.close()
```

This is a deterministic model, **not an integration with native subscriptions**.
It cannot revoke a snapshot already returned, erase a frozen shell/compositor,
prove physical key/data separation, authenticate IPC or keep an accepted view
current after the method returns. The existing synchronous snapshot methods
remain unchanged; new leases do not silently govern legacy callers.

The normal GTK session now also serializes all complete public v3 operations,
not only pipe exchanges. Stable operation-local retained state lets inherited
validators finish without concurrent close changing their inputs. Close clears
the shared cache before process cleanup; successful late commits and modeled
error-state writes cannot republish after that terminal boundary. Atomic commit
is acceptance, not final delivery: close may follow commit but precede receipt.
The GUI still needs its separate callback owner. This preserves
the existing wire and safe error codes. It cannot retract an earlier completed
response or erase all worker-local references. See the [direct-session contract](../clients/linux-gtk4-spike/README.md#direct-session-close-and-retained-state-publication).

## Experimental diagnostics projection (2026-09-08)

The explicitly unstable, feature-only stdio v4 catalogue deliberately adds
`export_diagnostics` with exactly `{}` arguments. Older experimental v4 builds
do not support this command; require the matching trusted feature host, without
fallback. V1/v2/v3 and the default build remain unchanged. The core reauthorizes
its current private session for every export; a missing/locked profile returns
`ProfileLocked`, and room selection is not required. No caller supplies a
profile/session capability, path, text, size limit or deadline.

The result contains only `diagnostics: {format_version: {major: 1, minor: 0},
text: ...}`. Both host and Python independently require the existing exact
14-line, LF-terminated ASCII core report, at most 1024 bytes: fixed synthetic
scope/nonclaim flags and five aggregate counts. The single-profile fixture
requires profile/session/action counts of 1/1/0 and at most 64 retained pending
plus terminal requests. Unknown fields or schema drift fail closed, rather
than exposing extra core data. No messages, handles, paths or secrets are added.

The export allocates no request/view, advances no work and does not invalidate
or renew leases. Its envelope still advances the deterministic request-ID
clock, so repeated reads can cross an existing deadline. The synchronous export
neither requires nor consumes an asynchronous `DiagnosticsReady` token.
The source-only adapter returns a frozen, repr-redacted `SyntheticDiagnostics`
count snapshot with no retained diagnostic cache. Its v4 wrapper also refuses
publication after the existing v3 terminal-close boundary, including before
lower-level child cleanup sets its closed flag.

This is not a leased/current-after-return report, secure IPC, secret-service
join, GUI widget or GUI automation dispatch. It cannot retract an already
accepted snapshot. Normal GTK/controller/launcher stays v3; production package
exclusions and all promotion gates stay unchanged. See [the tests and exact
execution scope](TESTING.md#experimental-diagnostics-projection-2026-09-08).

## Next implementation and acceptance steps

1. Review/fix the [refined admission and command catalogue](SECURE_CLIENT_ADMISSION_CONTRACT.md)
   against each actual core operation. Candidate confirmation lifetimes and
   uncertain-commit rules are now documented; trusted registry, authentication
   provider, encrypted peer bootstrap, real deadline/control-priority enforcement
   and resource-owner implementation remain open. Result/resource shapes and
   retirement/observation rules are now specified in the response candidate;
   their wire and runtime implementation remain absent. The separate request-only
   codec is implemented, not a runtime join.
   Mark absent operations unsupported; never simulate a production success.
2. Extend the implemented feature-only stdio v4 attachment bridge/shared trace
   to candidate owners and the remaining command catalogue. Cover attachment
   replacement, same-state invalidation, delayed/reordered replies,
   cancelled/expired/retried requests, slow readers and child death. Preserve
   v1/v2/v3 compatibility and do not wire real secret operations yet.
3. Join native lifecycle invalidations to the reviewed bridge; test locked
   clearing including accessibility surfaces and real desktop session loss.
   Source-only GUI automation must drive the normal handlers without granting
   unlock or modifying security state.
4. Add version/migration refusal and one executable trace for each implemented
   catalogue command. Obtain required independent/native evidence before secure
   projection or production enablement. The complete Step 09 remains open.
