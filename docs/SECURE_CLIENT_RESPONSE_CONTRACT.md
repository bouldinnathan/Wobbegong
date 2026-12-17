# Secure client responses and resource ownership

The 2026-10-11 bounded history ingress batch adds three ordinary command mappings
and `HistoryImport` progress. Completion freezes opaque unverified bytes, not a
contact-trust decision. At most four resources retain their original thirty-second
Begin deadline and charged zeroizing storage. The exact kind-9 name is published
only when the guarded progress delivery is accepted; Finish becomes ready at that
same delivery boundary. Repeated Finish preserves bytes and time. Discarding an
unpublished Begin view releases its reservation; acknowledgements of published
uploads retire request/view state, while resource release retires the exact input.
Upload replies carry weak constraints through actual encrypted writes and retire
on view invalidation, ACK, release, scope loss or expiry. There is no extraction,
VerifyContact consumer, confirmation/CAS or production promotion in this batch.

Status: **candidate ownership; experimental syntax implemented**, 2026-09-10.
This refines the inventory under [Step 09](IMPLEMENTATION_STEPS.md#09--freeze-the-clientcore-commands-and-views),
not the full client contract freeze. The [checked catalogue](secure-client-response-catalogue.v1.json)
defines 30 command mappings, 25 ordinary plus two observation view shapes,
five resource controls and closed result vocabularies. The validator checks documentary
consistency only. No code reads this catalogue to dispatch a command.

The [request codec](schemas/secure-client-v1/README.md) and separate opt-in
[response/control/hello codec](schemas/secure-client-response-v1/README.md) are
implemented as untrusted syntax evidence. The catalogue's allocation flags are
true only for this explicitly experimental syntax; runtime, resource-owner,
native-join, command availability and review gates remain false. Full semantic
resource ownership, admitted encrypted IPC, human authentication and a native
GUI join are absent. A separate opt-in
[TLS pair component](../crates/secure-client-channel/README.md) implements
transport evidence only, including an optional Linux pipe/deadline owner, not
these missing semantic resource owners or admission.
The request codec's existing domain/version/opcodes and published
bytes remain unchanged. These controls are **not additional command-v1
opcodes** and must not be smuggled into empty argument maps or frozen stdio.
The separate [Linux protocol owner](../crates/secure-client-session/README.md)
now executes the exact composite-suite exchange on both encrypted lanes, checks
peer role/attachment/lane and command/control sequences, and preserves original
receive/construction ages. This bounded composition is not admitted dispatch or
resource ownership; parsing a hello alone is not negotiation or permission to
enable any native command. Qualified review and the native authority join remain
open, with every runtime and command-availability gate unchanged.

The additional opt-in [retained storage owner](../crates/secure-client-session/README.md#opt-in-retained-application-storage)
implements actual charged buffers as a prerequisite: four attachment storage
owners, one MiB each/four MiB shared, reserved ordinary-control and invalidation
capacity, private immutable handles, scoped read/consume and loss cleanup.
Stale handles remain charged until dropped. Its 512 data segments are not the
semantic request/reference/view tables below. It issues no wire reference,
checks no native permission or response fact, and has no view expiry or native
dispatcher. Therefore `resource_owner_implemented` and runtime/availability
flags remain false. The eventual lifecycle owner must join storage teardown to
protocol/native loss; independent storage acceptance is not that join.

The opt-in [request client](../crates/secure-client-session/README.md#opt-in-client-request-correlation)
now joins actual GUI-role protocol and charged storage ownership. It retains
immutable sent command bytes, enforces 64 request/eight pending limits, checks
Accepted/Rejected/Terminal correlation, queues acknowledgments from retained
tokens and bounds their outstanding receipts. Original pending/control ages and
paired teardown are enforced. These are client-side peer claims, not core
admission, legitimate reference issuance or verified native effect evidence.
With that feature alone, views/observations/invalidation close the client rather
than imply their missing semantics. The further opt-in
[ordinary-view owner](../crates/secure-client-session/README.md#opt-in-ordinary-peer-views)
now joins exact terminal/Ready/consume correlation, charged peer snapshots, the
existing local age component and conservative client invalidation. Observations,
core issuance/current authorization and renderer publication remain absent.
Peer payloads and age fields are not verified native facts. All catalogue runtime/resource-owner/native-join and
command-availability flags therefore remain false.

The opt-in [core request owner](../crates/secure-client-session/README.md#opt-in-core-request-owner)
now implements the bounded kind-7 request subset and one-use diagnostic views.
It owns its protocol/storage, issues nonrepeating connection-local names,
publishes Accepted before capture and retires only an exact published terminal.
Only actual attachment-local diagnostic bookkeeping executes; all other commands
refuse without effects. Profile/fresh-auth/process admission, remaining resource
kinds, native dispatch and renderer joins remain absent, so this does not promote
any catalogue flag or production gate. Older component-specific limitations above
describe those features alone, not completion of the full ownership contract.

The further opt-in native-profile mode now joins actual registry listing and
exact published kind-1 reference retirement. Releasing a profile-list reference
never deletes or changes the trusted configuration; a later list uses a fresh
name for that slot. The existing targetless invalidation conservatively retires
all attachment views, preserving immutable published terminals and original ages.
Client resource-release receipt correlation and one-notice cross-lane quarantine
are implemented; selected-profile/fresh-human/native/renderer authority and all
other resource kinds remain absent. No catalogue or production gate is promoted.
[Current evidence](TESTING.md#profile-reference-retirement-2026-09-10).

## Why the response work needs ownership rules first

The request codec accepts a kind-7 `request-ref`, but the previous contract did
not say where it came from. It also lacked terminal-request retirement, secure
view consumption/release, explicit observation stop and persistent-operation
enumeration. A channel that accumulates 64 unretirable request records is not a
usable long-running client. A response codec alone would preserve those gaps.

Actual native results impose additional limits:

- [Lifecycle views](CLIENT_LIFECYCLE_VIEW_CONTRACT.md) expose only five states,
  a subscription-local sequence and terminal closure. They expose no lock reason,
  cleanup acknowledgment, authorization revision or human-authentication proof.
- Native `Interrupted` can follow a commit. It is not evidence of rollback or
  permission to make a replacement send. See [reply-consumption checks](../crates/secure-endpoint/src/integration_evidence/native_lifecycle.rs).
- The [native admission-deadline batch](TESTING.md#native-request-admission-deadlines-2026-09-10)
  carries one private deadline across queueing, operation polls and consumption.
  It is not a client-view timestamp, cross-process clock agreement or proof
  that a non-yielding operation cannot finish a commit after its deadline.
- [Received ACK evidence](../crates/secure-endpoint/src/integration_evidence/owned_received_ack.rs)
  authenticates one recipient acknowledgment for the original DM operation;
  carrier acceptance/storage and a GUI receipt do not do that.
- [Contact pin results](../crates/secure-endpoint/src/integration_evidence/owned_contact.rs)
  can report unchanged authenticated state without an original commit/anchor.
  [Recovery/delete results](../crates/secure-endpoint/src/integration_evidence/recovery_delete.rs)
  distinguish new application from exact existing effects. None authorizes a
  product `LocalDurable` claim or exporting its trusted Rust object to the GUI.

## 1. Three different owners

| Owner | Retains | Ends when | Must not imply |
| --- | --- | --- | --- |
| Request record | One admitted request, its exact original command/target, pending state and immutable terminal metadata | Exact terminal acknowledgment, or attachment destruction | Erasure/reversal of its durable operation |
| Response view | One minimal bounded snapshot and its current owner/authorization/snapshot/expiry binding | One consume attempt, release, five-second expiry, invalidation or owner loss | Continuing authority after release to the renderer |
| Resource/observation | Issued lookup reference or separately installed coalescing subscription | Explicit scope-specific release/stop, invalidation, resource deadline or owner loss | Transferable bearer authority, a request replay slot or private native handle |

Core-private bindings include core/peer/attachment incarnation, selected profile
lease incarnation, resource/projection generation, authorization revision, exact
operation/target, validated history or snapshot, native lifecycle context and
deadline. Do not serialize native revisions, keyring objects, OS identifiers,
raw paths, anchors, private keys, routes or constructor arguments. Protocol
correlation tokens are separate connection-local values and are never logged.
Every record is explicitly `loggable: false`; `contains_user_payload: false`
means only that it lacks the view body, not that identifiers are public or safe
for diagnostics/discovery.

The core supplies all identifiers through its reviewed internal owner, never
from a GUI-provided seed or `authenticated` flag. A 16-byte token is not proof
of issuance. IDs never repeat or retarget during an attachment, including after
slot reuse; exhaustion closes instead of wrapping. A new attachment/profile
lease cannot inherit old references merely because a number or public identity
matches. The opt-in request subset now uses an internal OS-random-start checked
128-bit sequence shared by its request/terminal/view names; zero/failed entropy
and exhaustion refuse without fallback or reuse. Subsequent names are predictable,
not secret bearer credentials. Publication/phase and exact attachment-owned table
checks remain mandatory, including for guessed future names. This is not global
uniqueness or native authorization. The opt-in profile subset shares this issuer
and enforces publication before exact retirement; remaining reference kinds and
the full authenticated registry remain missing.

## 2. Request acceptance, completion and retirement

1. Authenticate/admit the peer before parsing application traffic. Validate the
   next nonzero command request number and fixed request syntax. Malformed,
   replayed, gapped or downgraded records close without effects or raw diagnostics.
2. A valid but unadmitted request can receive `RequestRejected` with a closed
   refusal. Advance the connection's request high-water mark, but do not create
   a resource or call native work. This form always means **no effects from this
   request**. It is not legal after any effect-capable admission. Output limits
   still apply; if the bounded refusal cannot be sent, close instead of queueing.
3. Before effects, reserve one of 64 request records, one of eight pending slots,
   terminal metadata capacity and the required byte/reference budgets. Prepare
   `RequestAccepted`, including a newly issued kind-7 `request-ref` bound to the
   exact command request number. Publish/queue that notice before starting work.
   The raw request number alone is not the cancellation reference.
4. Complete the request once with `TerminalNotice`. It binds request number,
   command, issued request reference and a fresh 16-byte terminal token. A closed
   completion category, effect disposition and optional refusal are immutable.
   If an authorized result snapshot exists, its separate view token is included;
   no message, profile label, contact identifier, path or backend string appears
   in the terminal notice itself. Release the pending slot, not the replay record.
5. `AcknowledgeTerminal(request-ref, terminal-token)` retires only the exact
   terminal request and discards its remaining unconsumed views. It cannot
   acknowledge a pending request or a different terminal generation. Preserve
   the monotonic request high-water mark forever within the attachment, so a
   replay of the retired command still cannot run.

That acknowledgment is **not a recipient message ACK**, successful rendering,
disk durability, consent, native cleanup, an operation deletion or authorization
to retry. Already published longer-lived resource refs and installed observations
have independent owners. Retiring a request never removes the core's persisted
operation/reconciliation record. Losing the acknowledgment may retain the request
until disconnect; do not evict a live/unacknowledged record to make room.

The client sends an acknowledgment only after it has consumed or intentionally
discarded the terminal result. Neither a reply nor an acknowledgment is guaranteed
to arrive after connection loss. Reconnect uses fresh authorization and bounded
operation enumeration, not a replay of the old command or attachment reference.

### Effect and refusal are separate facts

| Category | Allowed meaning |
| --- | --- |
| `NotApplicable` | Read, prepare, attachment, custody, subscription or cancellation-request bookkeeping; no claim about a separate targeted operation |
| `NotApplied` | Core has affirmative evidence that this persistent effect did not apply |
| `Committed` | Core has verified the exact operation's new or retained application; not a product durability or delivery claim |
| `Indeterminate` | Effect may have applied; reconciliation is required before a replacement effect |

Create/resume, contact confirmation, send/retry, recovery confirmation,
revocation and deletion require one of the latter three effect dispositions.
Other commands use `NotApplicable`; `CancelPending` separately reports its
target's effect disposition. `Succeeded` has no refusal. A persistent successful
result requires verified `Committed`; successful nonpersistent results use
`NotApplicable`. `Refused` includes one closed refusal and may still have a
committed or indeterminate effect. Never map `Interrupted`, dropped oneshot,
timeout, cancelled future or lost reply directly to `NotApplied`.

`Applied` versus `AlreadyApplied` in a successful view describes verified exact
application, not the existence of a fabricated historical commit. Current target
state alone is not proof of an arbitrary operation's past outcome. Persistent
client-operation identity, intent binding and atomic reconciliation joins are
still prerequisites for exposure; the lower-level native outcome is insufficient.

## 3. Two-phase views and callback publication

`ViewReady` contains only the issued view token, original request/command,
closed view kind and a connection-local projection generation. It is not the
plaintext snapshot. The future client sends `ConsumeView(view-token)` through
the separately admitted bounded control path. The core removes the one-use view
entry, then rechecks its original prerequisite, peer/profile ownership, native
authorization/lifecycle, target/snapshot binding and original deadline before
returning a `ViewDelivery`. Refusal produces `ViewUnavailable` with a closed
category; a failed consume never leaves the view reusable.

The five-second deadline begins at capture, not receipt of `ViewReady`, control
receipt or eventual callback execution. The opt-in Linux
[age component](../crates/secure-client-age/README.md) implements local clock
accounting and conservative consume-start correlation, not the full transport
or owner join. Core starts the window **before** snapshot capture. Client starts
its pending consume age **before** queueing/emitting that exact control. At core
consumption, `remaining-age-ms` is the whole milliseconds left to the original
deadline, rounded down, restricted to 1–5000. The proposed `ViewDelivery` must
authenticate this budget together with its exact attachment, control, view token,
projection generation, kind and payload. The experimental wire carries that
asserted field; parsing it does not authenticate its budget or implement the join.

Client deadline is **local consume start + remaining budget**, never reply
receipt + budget. Recheck the same deadline at every queued callback and before
display reuse; do not renew it on checks, repeated observations or retries.
The same-kernel/common-rate and stable time-namespace prerequisites, conservative
inequality and observed namespace-change fencing are described in the age crate.
Clock values/namespace pins cannot authenticate peers or establish those
cross-process prerequisites. Separate-kernel/VM clocks and checkpoint/restore
are unsupported. Actual authenticated budget delivery, scoped owner admission,
renderer clearing and suspend/desktop acceptance remain unresolved.

No GUI clock, relative TTL restart or unsigned timestamp may extend the window.
Age success is never current authorization or a publication permit. Expiry drops
plaintext while retaining only bounded terminal metadata until acknowledgment.
Refreshing a display is a new authorized read, never re-execution of a committed
mutation. Checks are cooperative, not preemptive erasure during a stalled or
suspended process; the owner must clear before subsequent use/resume.

`ReleaseView` discards without returning plaintext or changing the request's
terminal result. `AcknowledgeTerminal` also discards the request's unconsumed
views. Once delivered, renderer-owned bytes need their own callback-generation,
deadline and lifecycle check immediately before publication. Every lifecycle
notification, even another `Unlocked`, invalidates older snapshots; navigation
or target replacement invalidates the affected scope. Clear message, draft,
search, accessibility, notification and preview surfaces on invalidation,
disconnect, parse failure, expiration or lost owner. Clear before requesting a
replacement. No protocol can retract screenshots or bytes already copied by a
compromised shell.

## 4. Observations are independent of the installation request

`ObserveLifecycle` and `ObserveDelivery` are **short installation requests**:
within the normal 30-second work bound they either refuse or finish with one
subscription-install view. That view contains a separately issued 16-byte
subscription token, initial sequence one and the minimal initial snapshot.
The request can then be acknowledged/retired without stopping the observation.

The catalogue's `attached` prerequisite for `ObserveLifecycle` is a minimum
admission condition, not a promise that a native profile controller exists.
With no selected profile/controller, or an already-terminal source, installation
refuses `Unavailable` (or `Fenced` for a fenced source);
it does not mint a subscription or invent a sixth native state. Once selected,
the observation is bound to that exact profile lease and can be installed or
remain active while locked. Ordinary lock/idle/suspend invalidation clears older
views but does not itself end this content-free lifecycle observation; project
the actual conservative native state and terminal bit. A terminal native loss,
profile replacement or detach ends it. Delivery observations require current
unlocked authorization and end when that authorization is lost.

Install at most two observations per attachment, subject also to the native
controller's existing limit. The core retains the subscription separately from
the request, so no observation permanently consumes a pending-request slot.
After the install view is consumed, updates use `ObservationUpdate` bound to
the attachment/subscription and a strictly increasing subscription-local
sequence, plus a new view token. The bridge sequence is not a native OS-event
count or authorization revision. Updates coalesce to latest state; retiring
superseded unconsumed update views is mandatory, not an unbounded queue.

Updates use separate `lifecycle-observation` (state, terminal) or
`delivery-observation` (operation ref, delivery state) payloads. They cannot
reuse an installation's sequence-one view or invent an application disposition.
The initial lifecycle view lacks a terminal field, so already-terminal sources
must refuse installation rather than silently projecting an active observation.

An unconsumed installation view expiring or being discarded stops that newly
installed subscription; otherwise an unreachable subscription could leak a slot.
Consuming the view activates update delivery only after current-owner checks.
Observation activity does not renew native idle time or authorize content.
The 30-second deadline bounds installation/work, not a passive observation's
entire lifetime. Its owner remains the attachment and current profile/scope.

`CancelPending` can cancel installation work only while its request is pending.
It does **not** unsubscribe after installation. The separate
`StopObservation(subscription-token)` ends the exact observation, drops its
retained update view and attempts one bounded `ObservationEnded`. That terminal
notification does not require an acknowledgment loop; local stop/transport loss
also clears the client. Same-scope native terminal loss ends the observation;
sequence exhaustion reserves the final sequence for ending instead of wrapping.
End reasons are `Stopped`, `AuthorizationLost`, `ProfileChanged`, `Unavailable`,
`Fenced`, `Expired` and `SequenceExhausted`. An applied stop emits one end record,
never an additional Applied control receipt. A terminal `Fenced` projection
takes precedence over unavailable state. No synthetic stop is a native cleanup
acknowledgment.

## 5. Resource issuance, invalidation and budgets

All thirteen existing request-reference kind numbers keep their meanings.
The [catalogue](secure-client-response-catalogue.v1.json) records per-kind live
caps and owner bindings, with a shared maximum of 256 issued references per
attachment. These are candidate ceilings, not measured release evidence.

View-created references pass through `ReservedUnpublished` → `Published` →
`Retired`; these are private owner states, not client-provided wire fields.
Reserve their slots/backing bytes before capture, but refuse even correctly
guessed tokens while unpublished. A successful current `ConsumeView` publishes
the view's newly issued references atomically with the accepted delivery.
Discard, failed consumption, expiry or invalidation drops those unpublished
reservations and their dependent resources; an unconsumed preview must not leak
draft/intent/candidate slots. This does not retire an independently published
reference merely mentioned again in another view. Accepted request refs and
terminal tokens are published with their own protocol notices, not by a view.
Delivery failure follows bounded teardown/reconciliation, never retargeting or
pretending the delivery/consumption was rolled back.

- Profile refs come only from the trusted registry's at-most-four current slots;
  listing returns ordinal labels 1–4, never store paths or user-authored labels.
- Contacts, conversations and devices resolve current authenticated core state,
  not display-name equality. A cursor binds its exact conversation/query,
  authorization and immutable snapshot; it cannot resume a different search.
- Draft refs bind one immutable conversation/body and expire within 60 seconds.
  Intent refs bind one immutable reviewed target and the existing 60-second
  confirmation limit. A ceremony does not restart either deadline.
- History/recovery/range candidates require separately admitted core-owned
  resources. The GUI cannot register arbitrary paths, source buffers, Rust
  handles, expected digests or verification receipts as those resources.
- An operation ref resolves an authorized durable operation in the selected
  profile, never the carrier's raw receipt or a transient delivery counter.
  Re-enumeration produces a fresh ref after reconnect. Its persistent identity
  and sealed state remain core-private; retirement of the GUI ref does not delete it.
- An owned-event ref can be issued only for a currently authorized self-authored
  event. A peer message has no such deletion ref. A deleted/changed target cannot
  silently become a new event behind the same token.

All aliasing/backing buffers count. Reserve the encoded response, decoded
snapshot, draft/preview/candidate data, queued copies and issued refs before
allocation/publication. Shared retained buffers must be charged conservatively
to each retaining attachment unless a separately reviewed accounting scheme
proves otherwise. A small token is not permission to retain unbounded history
or recovery data outside the 1 MiB attachment/4 MiB global application budgets.
Native storage, cryptographic and transport internals retain their own separate
budgets; these application caps do not certify total process memory.

Page arrays have at most 64 entries **and** the complete encoded record is at
most 65,536 bytes; 64 × 8192-byte bodies do not fit and must not be allocated as
one reply. Return only complete bounded entries and an exact scoped next cursor.
Each message has a page-local ordinal, self/peer author indicator and literal
UTF-8 body; no raw envelope, signature, key, capability or full repository row.
Ordinals are unique/increasing within the page and are not durable message IDs.
Search echoes only its bounded literal query. Render all text inertly; markup,
control characters and Unicode are never script or authority.

`ReleaseResource` retires only the exact issued GUI reference and its dependent
views. It cannot delete a contact, profile/store, device, message or durable
operation, or change an immutable draft already captured by admitted work.
Requests already admitted retain their own charged target context. Request refs
use `AcknowledgeTerminal`, not generic release; selected profile ownership uses
switch/detach, not generic release. Release of an unselected profile-list ref
does not change the trusted registry. Never retarget or reuse a released ID.

Loss of authorization/profile/owner invalidates the affected sensitive scoped
refs and views. Request/terminal metadata can remain content-free for acknowledgment;
that does not preserve any old effect authority. Outstanding installation work,
delivery observations, sensitive candidates and pending confirmations are
cancelled/dropped when their prerequisites are lost. Content-free lifecycle
observations follow the distinct lease/terminal rules above and can survive an
ordinary lock of the same profile; attachment-owned profile-list refs depend on
registry/peer ownership rather than unlocked authorization. A GUI-set lifecycle
value or test API cannot trigger
an authoritative scope change or claim its completion.

## 6. Minimal result shapes and honest statuses

The machine catalogue is the exact candidate field-name/closed-type inventory
for all 26 view families. It is not a CDDL program, a generic runtime type system
or permission to serialize these strings as wire keys. Important constraints:

- Lifecycle uses exactly `Locked`, `Unlocking`, `Unlocked`, `Unavailable`,
  `Fenced`. Do not invent a reason from a collapsed native state.
- Initialization reports the verified initialization/reconciliation category
  separately from lifecycle state; completion need not mean locked or unlocked.
- Lock/detach report `Unacknowledged` or `Quiesced` separately from state.
  `Quiesced` requires actual bounded native and attached-worker cleanup proof,
  which the current GUI boundary lacks. No reply after disconnect is guaranteed.
- Contact comparison returns an intent plus the complete 32-byte safety code
  from the [identity implementation](../crates/secure-identity/src/lib.rs), always
  marked `unconfirmed`. Rendering/clicking it is not the trusted comparison
  ceremony. No private keys or full identity history are returned.
- Successful contact pinning distinguishes new application from verified
  unchanged state; it must not fabricate a prior commit for the latter.
- Recovery preview displays the exact core-selected 32-byte target device ID,
  1–32 sorted unique conversation refs, ordered inclusive range and bounded
  live/tombstone counts. Raw displayed range values cannot replace its original
  range ref or alter the retained confirmation target. No recovery secret or
  bulk transfer is a GUI reply.
- Device revocation binds the full authenticated 32-byte device ID plus issued
  device ref and whether it is this device. The [identity type](../crates/secure-identity/src/lib.rs)
  fixes that width. A label or ordinal alone is not sufficient target verification.
- Deletion preview binds the owned event/conversation and at most 256 UTF-8
  bytes of inert preview. Local application/propagation never guarantees erasure
  of other people's retained copies.
- `DeclaredTargetsSatisfied` means only the declared propagation targets were
  satisfied by their required evidence, not global delivery, anonymity or erasure.
- `CarrierAccepted`, `CarrierStored` and `CarrierPartial` remain carrier claims.
  `RecipientAcknowledged` requires the endpoint's authenticated original-DM
  recipient ACK evidence. Submission/cancellation uncertainty stay explicit;
  carrier cancellation never rolls back an already committed local message.
- Cancellation returns the original target request and a closed observation
  (`cancelled-before-effect`, `cancellation-requested`, `already-terminal`,
  `unknown-target`) separately from the target effect. A failed lookup or lost
  reply is not proof of no prior effect.
- Diagnostics contain only bounded attachment-local counts and closed lifecycle
  state. No timestamps, paths, IDs, payloads, error strings, source hashes or
  private test transcripts are included. This is not a core-wide inventory.
- External action results are inert profile/conversation/settings/dismiss
  navigation. Exactly the corresponding issued ref is present for profile or
  conversation; neither is present for settings/dismiss. No URI, command, shell,
  remote fetch, browser launch or unlock approval is returned.

## 7. Independent bounded control path

The five proposed controls are not ordinary message commands and must not
compete for a free pending-work or terminal-request slot. They have an exact-next
nonzero control sequence separate from command request numbers. The proposed
reserve is four control records, at most 1024 encoded bytes each, at most 8192
retained control bytes per attachment, and a five-second processing/partial
control deadline. That 8192-byte reserve is included in, not added to, the total
1 MiB/4 MiB application limits. No control renews idle authorization.

The catalogue assigns an explicit `budget_class` to each proposed record.
`ViewDelivery` is already-reserved **view/data output**, up to the 65,536-byte
application ceiling, even though it correlates to a consume control number.
Its payload does not occupy the 1024-byte control-frame budget. Reserve data
publication capacity before accepting consumption; if publication cannot finish
within the original view deadline, discard and emit bounded unavailability or
detach, without retaining/retrying the payload in the control queue. A payload
blocked on data output cannot block view release, observation stop or invalidation.

`ViewUnavailable`, `ObservationEnded`, `Invalidation` and `ControlReceipt` use
the small control reserve. Reserve input and worst-case bounded outputs before
accepting a control. One of the four control-record slots is always reserved
for unsolicited invalidation and is never lent to data or ordinary control
replies. Coalesce repeated invalidations conservatively; failure to deliver or
make control progress by its deadline terminates the attachment. A second
receipt must not turn one stop operation into an unreserved output queue.

Reserve actual queue/parser/output capacity before admitting normal work. If
control progress cannot be established, clear/detach and revoke through the core
owner; do not acknowledge cleanup or silently drop invalidation. A reserved
logical queue alone does not solve transport head-of-line blocking: reviewed
encrypted transport/bootstrap must provide the actual bounded priority or
separate-stream behavior. It may not create a plaintext side channel.

The isolated TLS evidence component gives control and data distinct ordered
streams and pins both peers, then binds the two sessions using TLS exporters.
Its optional Linux pipe owner now drives both streams with absolute five-second
handshake, retained-input and outgoing deadlines, an absolute kernel timer and
whole-pair teardown. Three ordinary control slots plus one opaque reserved slot
remain independent of the one-slot data queue. This is transport capacity, not
the complete semantic control/parser/global-byte budget above. The caller must
drive the owner; unscheduled/suspended code cannot clear native/renderer memory.
The transport alone assigns no semantic controls: a decrypted opaque record is not an
`Invalidation`, `ControlReceipt`, view or authorization. A second reserved record
closes rather than guessing coalescing. Native revocation/renderer clearing,
resource ownership and cleanup acknowledgments still require their own join.
The separate protocol owner now routes codec-classified responses and reserves
the slot only for `Invalidation`, while consuming held control before data.
Those are syntax/routing checks, not verified invalidation or response facts;
there is no cross-lane total order. The opt-in profile core now coalesces its
targetless invalidations conservatively under the earliest pending deadline and
never enqueues a second occupied reserved record. The ordinary-view client holds
one bounded newer Ready notice while processing control, without exposing a view
or renewing its original notice age. That is not full resource/native authority.
See the
[transport test scope](TESTING.md#secure-client-tls-pair-2026-09-10).

Controls cannot mint references, inject native observations, provide fresh-auth
results, bypass current-owner checks, delete durable state or cause a new send.
Unknown/foreign targets affect no other owner. A `NoCurrentTarget` control
receipt is a current lookup result, not proof of historical completion/erasure.
Control receipts are not themselves request records and need no recursive
acknowledgments. Overflow, replay or attempting any number after consuming the
final nonzero `u64` value closes without wrapping. The final value may be queued
or consumed once; closure is not an instruction to discard that last valid
record before it can be delivered. This is protocol consumption, not native
acceptance, an effect or a terminal-result acknowledgment.
Experimental record schemas and closed failure encodings now exist; actual
admitted dispatch, semantic scheduling and resource accounting remain absent.

## 8. Missing entry points and acceptance order

The 2026-09-17 [conversation-list grammar](schemas/secure-client-response-v1/README.md#conversation-list-addition-2026-09-17)
adds command 27/view 26 for bounded persisted-pin discovery without requiring a
previous contact reference. Existing selectors and vector rows remain unchanged.
It exposes only syntax: count 1–32, ordered distinct conversation candidates,
literal peer identities and an optional exact-snapshot cursor. The core still
refuses it; fresh-output admission, actual resource issuance/publication and
native/GUI joining remain open. A persisted pin is not a new human comparison.

Contact/device/operation enumeration is necessary for a usable restarted client.
The candidate adds proposed `ListContacts`, `ListDevices` and `ListOperations`
families, all **unavailable and without opcodes**. Each needs current selected
authorization, bounded count/cursor pagination and fresh scoped refs. Operation
listing is conversation-scoped and resolves persisted originals, never a new
send. These cannot be implemented by replaying an old `SendDm`, guessed IDs or
passing a filesystem path. History/recovery ingress and target enrollment retain
their separate broker/authority contracts.

Next implementation order:

1. Review these shapes against native operations and complete the local age
   component's authenticated peer/transport/owner join, encrypted control prioritization, resource
   issuance and persistent-operation enumeration. Keep unsupported families closed.
2. Review the now-implemented experimental schemas, selectors, vectors and pure
   codecs and the now-implemented Linux protocol composition, then complete the
   real peer/process admission and semantic resource state machine.
   Preserve current command-v1 and synthetic stdio bytes; never silently broaden
   old decoders or treat syntax validation as peer admission.
3. Implement the real owner/state machine
   with byte reservations, terminal retirement, one-use views, separately owned
   observations and immutable target lookup. No native dispatch until reviewed
   profile registry, encrypted peer admission and fresh-auth provider exist.
4. Test all 27 mappings and the five controls with duplicate/gap/foreign/stale
   tokens, ABA reuse, arithmetic exhaustion, full tables, byte amplification,
   early/late ACKs, failed consumption, installation-view expiry, coalescing,
   unsubscribe races, blocked data queues, post-commit interruption and reconnect.
   Validate locked clearing and callback publication separately from core acceptance.
5. Join the reviewed native lifecycle slice, then contact/DM/delivery and the
   remaining confirmation flows. Run genuine Linux GUI/desktop/two-endpoint
   evidence, qualified independent review and normal-build test-hook exclusion.

The source-only GUI test API cannot issue any of these references or supply
authentication/commit/cleanup results. Production, `LocalDurable`, release and
contribution/compute gates stay closed. This contract does not meet physical
key/data separation, platform acceptance or the full multimedia/distributed
product goal. Later-platform expansion remains advisory for the initial Linux
release as specified by the [platform plan](PLATFORM_TEST_PLAN.md).
