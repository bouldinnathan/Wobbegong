# Linux secure-client launcher and fresh authentication

Status: **candidate design with credential, child-process and session-membership evidence**, 2026-09-12.
The [admission contract](SECURE_CLIENT_ADMISSION_CONTRACT.md) remains candidate;
its commands remain unavailable. This document is not an independent security
review, deployment authorization, new privilege policy or production gate.

The immediate deliverable is an unprivileged, supervised core/GUI attachment
with encrypted application traffic, trusted profile selection and genuinely
fresh, operation-bound authentication. It precedes native GUI dispatch and real
desktop/SSH acceptance. It does not complete the distributed multimedia product
or establish physical key/data separation.

## Implemented versus missing

### Original-operation abandonment consent (2026-10-12)

The selected confirmation's fresh ceremony now retains a fixed immutable
`NativeAbandonmentConsentViewV1` and requires a distinct
`NativePromptAbandonmentConsentV1`. Host requests/replies and prompt
configuration/completion use disjoint abandonment domains. Legacy account
transcripts retain their original bytes and cannot satisfy this operation.
The description names the historical peer commitment and original operation
fingerprint, not a friendly name or current verification state.

The separately admitted GTK prompt keeps that literal description visible while
checking the account, then focuses Cancel and enables a separate “Abandon
verification” button. Password Enter cannot authorize this action. Changed labels,
markup, reparenting, lost mapping/display or cancellation refuse the result. The
entry continuously checks its original parent/deadline; exact worker cleanup
precedes its distinct completion and exact prompt reaping precedes the host receipt.
No clock, capacity or PAM/helper policy is relaxed.

Public data equality and UI transport methods are not native authority or physical
human detection. Controlled false-consent and GTK input fixtures are separate from
installed-account/keyring and genuine human acceptance. Persistent abandonment,
uncertain-effect reconciliation, affected-output retirement and the ordinary
native/GUI workflow remain open. Production gates remain closed.

### Fresh abandonment workflow (2026-10-12)

The workflow remains in progress. The original native confirmation now has fixed
`begin_fresh_authentication` and `poll_fresh_authentication` methods. Its selected
supervisor must first own an admitted credential host and call
`configure_fresh_authentication_service` before supervision starts. The actual
source supplies a fresh membership/account monitor; the concrete counter worker
must join and consume the matching persisted debit before any host request starts.
All original request/source/native/child/desktop/clock checks remain required.
Returned progress is descriptive, never consent or accepted completion authority.

The host retains the charged job outside caller borrows. Weak native bindings do
not extend custody, and caller abandonment revokes the job. Host and worker cleanup
both finish before its backing is released. Ordinary launchers do not configure
this path. Expected debit/account refusal currently closes the enclosing path;
it does not grant a retry, refund or inferred success. Trusted operation consent,
exact mutation/output transition and composed native/GUI acceptance remain open.
See [current evidence](TESTING.md#fresh-abandonment-workflow-2026-10-12).

The dedicated abandonment requester now exercises actual child intake and retained
native preparation through a private source/counter/host campaign. The new attachment
wrappers install only the exact preview and confirmation handoffs; normal launcher
configuration is unchanged. Controlled native data and the false-account prompt
remain explicit test artifacts. Source cleanup is intentionally unconfirmed by the
inert custody fixture even after both task handles join. This campaign establishes
neither installed-keyring/PAM custody nor actual GTK or independent-endpoint acceptance.

### Fresh-authentication work ownership (2026-10-12)

The original native abandonment confirmation can reserve its own fixed parent and
debit-worker accounting once. The concrete attempt owner retains this charge through
cleanup; its task keeps a Send lifetime lease until actual worker data destruction.
Whole-owner abandonment closes the original process pool and prevents a replacement
pool while the task survives. It never transfers main-thread counters across threads
or treats cancellation as proof of joining. Normal joined cleanup releases normally.

This closes a worker-lifetime prerequisite for the fresh-authentication join.
The native route only reserves backing: no account, digest, replacement clock,
credential receipt or arbitrary provider is accepted. The actual original account/
source/child/desktop and persistent-debit/host join, fresh operation consent and safe
mutation/output transition remain open. No ordinary launcher consumer is installed.
See [ownership evidence](TESTING.md#fresh-authentication-work-ownership-2026-10-12).

### Supervised credential host (2026-10-12)

The explicit supervisor route starts one fixed host while its exact bootstrap
controller remains locked and the actual chat attachment is pristine. It checks the
same retained trusted desktop, precharges fixed application ownership, and keeps the
host outside cancellable futures. Actual encrypted pairing gates selected work;
pairing alone supplies no account result. Source/child/core loss stops the host, and
supervisor cleanup includes actual direct-host reaping with its original stop ceiling.

This closes host ownership and startup-accounting prerequisites only. The combined
host/core-unlock-composition feature does not configure a host automatically, and
the normal launcher is unchanged. Request-specific account/debit/receipt backing,
fresh consent and safe persistent abandonment remain necessary. Component and
private-source fixtures are not human, installed-PAM or desktop acceptance.
See [exact checks](TESTING.md#supervised-credential-host-2026-10-12).

### Prestarted credential host (2026-10-12)

The separately admitted inherited credential host is implemented with
[component/process evidence](TESTING.md#prestarted-credential-host-2026-10-12).
The existing credential prompt must spawn before active custody;
the current profile-output retirement path is terminal. A prestarted host keeps
credential spawning outside the live custody process/thread while retaining the
original completed unlock and exact pending operation. It never opens custody.

The host accepts three fixed sealed public executables at startup and one encrypted
operation at a time. Its seven-right bootstrap is distinct from the unchanged
four-right worker and six-right prompt profiles. Disjoint message domains and fresh
request nonces bind sequence, account, original clock, operation context and startup
configuration. Each actual prompt retains its existing one-process/one-attempt rules.
A result requires that prompt's checked terminal exchange and exact zero exit/reaping;
the host's result/ACK/ready exchange finishes before another operation can start.
Cancellation cannot restore a crossing success and never refunds an attempt debit.

The host's idle process/time-namespace epoch grants no authentication time. Every
request retains its earlier supplied ceiling, at most 120 seconds, and each consumed
receipt is additionally capped at thirty seconds from request start and its actual
prompt's earlier receipt ceiling. Parent/host failure closes the path; retained owners
still owe checked cleanup. These are cooperative checks, not a hard real-time or
all-descendant cleanup guarantee. Admitted host/prompt code, loader, desktop and OS
remain trusted. No password traverses the host link or enters argv/environment/logs.

`native-linux-authentication-host-evidence` is explicitly selected and independent
of native custody features. The ordinary launcher does not install it. The separate
test feature admits a false-account protocol peer, never a production provider.
The exact native request/account/source/counter join, fresh explicit operation
consent and safe abandonment mutation/output transition remain open. Independent
security review and real PAM/human/desktop acceptance are not established here.

### Explicit fresh authentication across Lock cycles (2026-09-17)

`NativeProfileSupervisorV1::configure_repeatable_unlock_prompt` is a separate,
pre-start, nondefault joined-Unlock configuration route. It does not change the
one-attempt semantics of `configure_unlock_prompt` or opt normal launchers in.
It retains the originally authorized sealed program descriptors and protected
counter endpoint, not passwords, authentication receipts or unlocked sessions.
Configuration duplication never repins a substituted socket or opens the
original executable pathname. Desktop matching still is not attestation.

Each subsequent live retained-core request must differ from the consumed context
and pass current child/profile/source/account checks. It receives a new one-shot
counter owner, actual persisted debit, independently spawned credential process
and fresh account check. Reuse of the old context, active retirement, sticky
failure/lateness or supervisor cancellation refuses further work. The new owner
is constructed only after the old prompt and worker have retired; no old clock
or result is reset. Native custody and selected-source retirement remain separate
prerequisites enforced by the existing Lock/selection composition.

The trade-off is longer-lived public-code/service configuration and a more complex
retirement boundary, plus another prompt and counter round trip for every Unlock.
The unchanged account-wide 30-second cooldown also applies to a successful prior
attempt. An early second request currently closes the attachment on refusal;
there is no automatic retry or hidden credential cache. Two actual headless cases
cover successful reauthentication after that wait and immediate cooldown refusal.
[Exact evidence and limitations](TESTING.md#fresh-authentication-after-encrypted-gtk-lock-2026-09-17).

This improves fresh-authentication workflow, not endpoint trust. A compromised
OS/input path can capture a newly entered password; a compromised compositor or
screen recorder can capture displayed plaintext despite encrypted IPC/transport.
Installed-service/PAM, real-human/private-output admission and independent review
remain open. Production stays disabled and the full product is unfinished.

### Encrypted GTK manual lock (2026-09-17)

The opt-in authenticated profile composition now accepts the existing empty Lock
command. Admission irreversibly cancels the completed unlock scope and invalidates
old views to Unavailable. No new unlock, observation or private output is allowed
while that scope retires. A refused transition cannot resurrect either its
authentication or its unlocked projection.

The endpoint retains the exact old owner only for cleanup, drains its existing
membership query under the original fences, awaits actual native lock, and joins
the old source/owner. It then reselects the same configured slot, starts a fresh
locked owner and validates the actual child against that source before completing
the core request. Configuration identifiers remain stable; fresh ownership and a
new retained authentication request, not a changed ordinal, fence future unlock.

The fixed GTK Lock action stops the previous observation, requires the exact
`LockStatus { Locked, Unacknowledged }` view and applied terminal ACK, and installs
a fresh locked observation. The cleanup field deliberately does not claim all-
client Quiesced: the GUI is still running. Native custody release is observed
separately in the [isolated tests](TESTING.md#encrypted-gtk-manual-lock-2026-09-17).

The trade-off is additional local handoff work and a brief unavailable state.
Original request, source and cleanup deadlines are not renewed. Loss closes the
attachment rather than manufacturing successful Lock. Standard trusted OS/input/
display remains the boundary: this is neither secure erasure nor protection from
keyloggers, screen capture, a compromised compositor/kernel, or previously copied
plaintext. Normal-launcher/human/private-output acceptance and independent
encrypted endpoint workflows remain open; production remains disabled.
This section supersedes the historical notes below that the core/GTK Lock join
is missing; its intermittent pre-Lock timing failures remain unresolved.

### Acknowledged native manual lock (2026-09-17)

First-device and recovered native controllers now expose `lock().await` for
trusted local callers. Its first poll requests the existing priority revision
revocation; it does not queue behind ordinary work, declare the OS active or
authenticate anybody. Success requires the actual live owner to publish Locked
for that exact revision with no idle deadline, after in-flight work and local
custody have been dropped. A weak source reference allows actual source loss
to remain observable while the caller waits. Cancelling the waiter cannot
retract a revocation; later calls cannot refresh its original thirty-second bound.

The conservative `state()` projection may already say Locked before the owner
runs. It is not this acknowledgement. Likewise, the acknowledgement is not
external service/worker teardown, a durable receipt, memory erasure or permission
to display private data. The OS/compositor/input boundary remains explicitly
trusted; malware can still capture endpoint plaintext. Separate custody-release
and independent-reopen checks remain necessary for native evidence.

The encrypted core/GTK Lock join is still missing. A superseded completed Unlock
currently fails closed by retiring its attachment. Adding the native method does
not authorize retaining that attachment or emitting a successful GUI Lock ACK.
The next join must preserve source/child/selection checks, invalidate old views,
and acknowledge only actual checked completion. All production gates remain shut.

### GTK request-only authenticated unlock (2026-09-17)

The fixed profile window now offers Unlock after selected-profile observation
installation. Enabled means a request may be attempted, not fresh Locked state,
human authentication or permission to open custody. Click-time polling precedes
the request, and the native core still independently checks its exact child,
source, account, selection, retained credential and original deadlines.

The UI stops the old observation and waits for correlated End before Unlock;
it then requires the exact Unlocked view and applied ACK before starting a new
observation. This costs additional exchanges and keeps controls disabled while
they are incomplete. Neither a queued ACK nor a cached installation label can
stand in for a fresh snapshot. Only checked nonterminal Locked/Unlocked metadata
is projected; no private content is introduced. Callback/display/peer loss
retires the control; cooperative GTK is not preemptive erasure.

The [bounded GTK tests](TESTING.md#gtk-authenticated-unlock-controls-2026-09-17)
do not admit a normal launcher or establish real-human/desktop acceptance.
Standard trusted OS/input/display remains the boundary, with no protection from
endpoint plaintext capture by malware or screen recording. Encryption protects
transport bytes, not their compromised source or destination. Production stays
disabled, and private-output plus independent encrypted endpoint workflows remain.

### Authenticated selected unlock composition (2026-09-17)

The separate `native-linux-core-unlock-composition-evidence` feature now joins
the actual persisted attempt debit and retained account-check result to the
fixed selected `OpenExisting` operation. An explicit pre-start
`enable_authenticated_unlock_on_trusted_desktop` call additionally selects the
trusted Wayland boundary. The supervised child must complete encrypted renderer
startup; ordinary launchers and constructors do not enable this path.

The coordinator checks actual child, profile, account, source and original
request/credential clocks around restoration and before encrypted core output.
Only actual native Unlocked state can complete its exact core intent. Core
completion and lifecycle capture are bookkeeping, not alternative authentication
APIs. They accept neither a success Boolean nor a replacement native operation.
ACK retires the request but retains the charged live scope; another Unlock is
Busy. Continued lifetime uses the native idle/source/owner fences, not renewable
authentication. Lock, selection change, detach, loss or cancellation revoke it.

Actual native task destruction now precedes replacing a still-unsafe last status
with Unavailable; already established Locked, Unavailable and sticky Fenced
states remain unchanged. This covers abort and selected-binding loss, which
previously left an unsafe last status despite dropping custody. An abort request
or unexplained closed channel still cannot acknowledge cleanup. Failed opening
fences the registry; joining its tasks cannot relabel that failure as clean
reusable detachment.

The trade-off is repeated local ownership checks and a five-ms opening scheduling
tick; neither is a hard real-time guarantee. An earlier pre-ACK test timeout is
still recorded despite the subsequent complete eight-case pass. The
[isolated evidence](TESTING.md#authenticated-selected-unlock-composition-2026-09-17)
uses real GTK/process/crypto plumbing with synthetic accounts, PAM, counter and
custody services. It is not genuine-human, installed-policy or desktop acceptance.
Only lifecycle metadata is delivered here. Standard explicitly trusted OS/input/
display remains the chosen boundary: encryption does not protect plaintext from
a compromised endpoint, keylogger or screen recorder. No compositor attestation,
new deployment authority or production permission is inferred.

### Pollable custody with an independently retained owner (2026-09-17)

The selected-restoration operation no longer borrows its controller across the
asynchronous wait. Its private request owner holds only a weak queue sender and
read-only source/status receivers; the selected repository operation continues
using the exact non-owning selection watch. The real controller can now remain
available for source/child checks and explicit cleanup while restoration is
retained. Dropping that controller cannot be defeated by holding the operation.

The operation preserves its invocation context and checks selection, source,
epoch, owner and original operation/idle deadlines around each response poll.
It uses the ordinary controller's response-validation rules after the last
filesystem check. Refusal is immediate on the next observed poll; this is not
a filesystem watcher, preemptive erasure or acknowledgement of asynchronous
cleanup. A rejected buffered success does not roll back a completed controller;
the supervisor must fence the actual owner when final admission fails. Merely
discarding the returned operation is insufficient. Actual private-custody tests separately observe handle release and
successful independent reopening of unchanged identity.

The trade-off is additional bounded ownership/filesystem checking while waiting,
in exchange for a fixed operation that can coexist with the retained supervisor.
It accepts no arbitrary future, repository, provider or success Boolean.
The prompt and locked-only core/facade remain unchanged: fresh account-check
consumption, selected restoration, core success and trusted private-output
admission still need their actual composition. No native human/desktop,
installed policy, qualified review or production acceptance follows from the
[private fixture evidence](TESTING.md#independently-pollable-selected-custody-2026-09-17).

### Retained account-check consumption (2026-09-17)

The actual supervised prompt no longer collapses a one-use account check into
the same Boolean used for an already-spent attempt. Its concrete check moves
with the actual owned core intent into a private checked state. That state is
non-cloneable and retains only a non-owning selected-profile witness; it cannot
extend a native lease. The driver keeps checking actual child/profile/source/
account/request ownership and the original clock while the check is retained,
and consumes it by value under those same checks. Missing or spent attempts
cannot construct it. Cancellation and uncertainty discard it.

Private receipt validation binds the exact account and context and latches any
failure. It retains the original process and pinned time namespace; BOOTTIME
expiry continues across retention. A fixed earlier deadline also limits the
consumer. Neither clock is renewed from receipt time: consumption is capped at
the original core request and thirty seconds from ceremony start, conservatively
within the candidate thirty-second post-check window. Actual prompt retirement
must already have completed within its unchanged two-second bound. The public
`matches_context` method still tests equality only and is never a freshness or
authorization API.

This is an authentication-handoff building block, not the final unlock join.
The checked path still completes only Unavailable; no human/private-output permit,
custody opening, core success, installed policy or production authorization is
inferred. The [tests](TESTING.md#retained-authentication-check-consumption-2026-09-17)
pause only after real synthetic credential completion and exact prompt reaping,
then require revocation before consumption. Their scheduling hook cannot create
an account check or skip a driver check. The next join must consume this retained
ownership together with selected custody and private-output admission.

Transport encryption protects the carried bytes, not a hostile trusted endpoint:
OS/input/display compromise can observe or modify plaintext before encryption or
after decryption. That existing trust assumption remains explicit and unchanged.

### Selected storage to first-device lifecycle restoration (2026-09-17)

`native-linux-selected-unlock-evidence` now joins the repository's selected-open
operation to the existing trusted-Rust lifecycle controller. Its
[`unlock_selected`](../crates/secure-endpoint/src/integration_evidence/native_selected_unlock.rs)
accepts an actual selected attachment and a deadline, not replacement configuration,
keys, caller repository, provider future or password-success flag. It applies the
ordinary authenticated first-device role/history restoration before installing
any endpoint roles. Recovered-device controllers cannot consume this command.

The original invocation-to-consumption allowance, source revision and controller
epoch cannot be recaptured after scheduling or filesystem-observation delay.
Queue admission carries that exact context, even if the source changes before
send. The fixed owner queue retains its per-poll cancellation/deadline and
idle-lock behavior. Late queued selections
cannot replace a different completed unlocked scope. A non-owning watcher checks
the exact attachment again before consuming a buffered success, followed by
another original-deadline/source/idle check; stored custody
continues checking ownership on subsequent operations. Cached state and already
returned values remain subject to the existing stated limits.

This is a reusable trusted-controller operation, like the existing explicit
configuration-based evidence API, not fresh-human authentication. The normal
launcher, selected locked-only facade, prompt, core Unlock completion and private
output remain deliberately unconnected. Their next composition must retain the
actual child/source/selected owner, current operation and successful authentication
through custody and result publication. No production gate, privilege/deployment
decision or installed keyring/desktop trust is inferred from the
[focused tests](TESTING.md#selected-custody-under-the-lifecycle-controller-2026-09-17).

### Exact selected-profile storage opening (2026-09-17)

The independent `profile-open-evidence` repository feature now provides a fixed
`open_selected_repository(deadline)` building block. It opens only the retained
selected `OpenExisting` configuration; it cannot accept a replacement path,
handle, configuration or authentication flag. Missing endpoint wrapping custody
is refused, never generated. A unique lease binds the real registry, attachment
and selected slot through startup and later native operations.

Selection is reserved at invocation with a capped original 30-second opening
deadline. Started cancellation or uncertain opening fences ownership. Completion
ends only that opening clock: registry/attachment/path checks continue. Releasing
or switching a live selected repository fences the registry; other slots remain
separately owned. Native fields retire before the lease on Drop, without claiming
an acknowledged asynchronous bus cleanup. Already returned values and cached
metadata are not revocable. The chosen trusted-OS/desktop assumption is unchanged.

This is not the missing authenticated-unlock join. The native lifecycle facade,
fresh prompt/check owner, core Unlock success and private-output admission still
need one retained, cancellation-aware composition. Their existing unavailable
behavior and the normal launcher are unchanged; there is no public success
callback, human-auth permit, installed policy or production promotion in this
batch. [Storage tests](TESTING.md#selected-profile-custody-opening-2026-09-17)
must not be described as native application or GUI unlock acceptance.

### Diagnostic completion versus live-peer IPC loss (2026-09-17)

The older diagnostic-peer exit failure now has a controlled reproduction of its
close-before-exit mechanism. Closing encrypted pipes while a child is still live
must continue to fence the attachment and stop/reap that child; a local `close()`
is not a native Detach/Quiesced receipt or permission to retain private output.

The fixed own-build diagnostic fixture separates that negative lifetime case
from completing its local assertions and exiting zero. Two test-only pidfd-bound
stop rendezvous hold the before/after-close ordering, with parent-death SIGKILL
armed and the existing test deadline retained. No normal library, launcher,
wire protocol, runtime deadline, success predicate or production gate changed.
All original peer assertions still run. The
[positive and negative controls](TESTING.md#diagnostic-peer-closeexit-ordering-2026-09-17)
do not admit a compositor, trusted input, private output, native custody or a
normal GUI's graceful shutdown. Those independent acceptance requirements remain.

### Prompt/client launch-selection consistency (2026-09-17)

Counter-composition mode now requires the credential prompt's explicit Wayland
selection to equal the selection retained when its exact attached client was
launched. The child owner copies that bounded value before exec, while cleanup
ownership is still guaranteed; it is not reconstructed from a caller PID, current
environment, GUI reply or editable setting. The attachment's content-free
`check_launch_desktop` checks its original clocks, retained storage and live child
before and after comparison, and only while the attachment is pristine. Any
bootstrap progress makes this check unavailable, including after storage would
transfer to the core. Missing/different selection or lifetime uncertainty
closes the attachment and retains checked cleanup; it cannot be repaired by
supplying a matching value afterward.

`configure_unlock_prompt` enforces this prerequisite before any counter request,
debit or prompt spawn. Legacy non-counter modes retain their separately documented
contract. No feature/default, normal launcher, wire format, credential policy,
ledger behavior or production gate changed. The [bounded native cases](TESTING.md#promptclient-desktop-binding-2026-09-17)
check both permitted consistency and refusal without a counter connection/charge.

This prevents accidental cross-display configuration, not hostile-endpoint attacks:

| Observation | What it establishes | What it does not establish |
| --- | --- | --- |
| Equal retained selections | The owned launch and prompt selected the same absolute pathname. | The same compositor connection/inode, a trustworthy compositor, or renderer readiness. |
| Live attachment checks | The checked child/storage/original deadline have not been observed lost. | Human presence, account authentication or permission to release private output. |
| Encrypted credential IPC | Existing protected process-channel boundaries remain unchanged. | Protection from a compromised OS, input stack, screen capture or plaintext already displayed. |

Path replacement, same-user compromise and the OS/graphics stack remain within
the explicitly trusted-desktop threat model, not solved by pathname equality.
The fixture's chat-side protocol peer does not open a display; only its strict
launch-entry consistency is exercised alongside the actual GTK credential prompt.
Native private-output/custody admission, reviewed privileged deployment, actual
desktop lock/suspend and independent encrypted endpoint workflows remain open.
An existing diagnostic-peer exit failure also reproduces with the pre-turn session
implementation; it remains unresolved, not a passing whole-GUI campaign. No check
here grants Unlock or accepts Step 04.

### Standalone attempt-service ownership (2026-09-17)

The [normal root-side counter executable](../crates/secure-endpoint/src/bin/native-attempt-service.rs)
is now separate from the native client, GUI and credential worker. Only the
nondefault `native-linux-authentication-attempt-service-evidence` feature builds
it. Its CLI selects serving or explicit exclusive account provisioning, never
an alternate path, password operation or unlock. The root ledger/service is not
inherited by the normal launcher or unprivileged native counter-composition mode.
No service unit, installer, host execution or deployment approval is included.

Fixed protected runtime/storage paths are opened component-by-component without
following links and retained/rechecked. An exclusive runtime-directory lease
prevents cooperating duplicate daemons. Single-threaded socket creation uses a
temporary umask to create an exact root-owned 0666 node atomically; the root-owned
0755 parent remains non-writable to connecting clients. Connection permission is
not debit authority: the existing kernel-bound encrypted exchange determines the
account and charges only an already provisioned record. No caller Boolean, root
metadata, source fixture or ledger-health result grants native unlock.

The owner polls at most eight channels, one per kernel UID, under their unchanged
original five-second deadlines and bounded transcripts. Bad peers retire locally;
damaged retained service/ledger ownership stops the process. SIGTERM/SIGINT retire
channels and unlink only a freshly verified exact socket. A crash or substitution
leaves evidence and refuses automatic restart repair; any future operator recovery
must be separately scoped and must not erase charged account records. Actual
[private-namespace tests](TESTING.md#standalone-authentication-attempt-service-2026-09-17)
exercise the normal binary and real nonroot clients, not a substituted debit loop.

The security trade-offs remain explicit:

| Boundary | Implemented protection | Remaining exposure |
| --- | --- | --- |
| Service process | Full credential checks, single thread, no tracer/extra inherited FDs, dumps off, descriptor cap, `no_new_privs` | This is not capability reduction, syscall confinement, loader/environment admission or trusted-code provenance. |
| Local clients | Encrypted sender-bound exchanges, per-UID/global live caps and durable attempt budget | Same-UID code can exhaust its account; multiple accounts can exhaust service slots. Not general DoS resistance or human presence. |
| Lifecycle/storage | Retained paths, original channel clocks, sticky health, exact socket cleanup, no crash refund | Synchronous kernel/filesystem/crypto calls are not forcibly preemptible; host/hardware crash durability and deployment policy remain unaccepted. |
| Human endpoint | No new plaintext credential hop or custody-unlock permit | A compromised OS/compositor can capture keys, input and displayed plaintext despite encrypted IPC. |

Independent installed-code/confinement review, trusted input/private output and
authenticated custody remain necessary before native unlock and the independent
encrypted endpoint milestone. This source batch does not accept Step 04 or enable
production, remote sending or any contributor/compute capability.

### Counter-gated encrypted credential composition (2026-09-17)

The [combined native/GTK evidence](TESTING.md#counter-gated-encrypted-gtk-credential-composition-2026-09-17)
now exercises actual counter charging followed by the existing encrypted
credential process chain. It uses the two existing test opt-ins together, not
a new default feature, installed root service or root GUI. Synthetic namespace
root serves only the counter; the native supervisor, prompt and credential
worker retain the separately mapped nonroot account. The existing public dummy
PAM module is not a replacement for reviewed installed account policy.

Normal prompt retirement spends its slot permanently. A later live request can
take the existing Unavailable/refusal path, but cannot start another counter
worker, consume a second check or spawn another prompt. The counter-mode helper
now recognizes that spent state before its stopped-state refusal, fixing the
actual second-request failure exposed by the combined test. Cancellation before
prompt startup still refuses, original clocks remain in force, and retained
cleanup/failure checks continue independently. This is not retry or unlock authority.

The positive fixture observes one charge and two encrypted refusal/ACK exchanges;
post-check source/account/lock/storage loss cannot reuse the authentication result.
Cooldown and counter expiry cannot reach credential entry. The test root's ledger
is narrowly mounted from a fresh persistent filesystem directory rather than
weakening the runtime's tmpfs refusal. The fixture accepts only its exact single
non-skipped child test, bounded output, empty diagnostics and actual cleanup.

Remaining boundaries are installed-service/code/confinement review, trusted human
input/private output and authenticated custody admission, followed by independent
encrypted endpoint workflows. A UID budget can still be exhausted by other code
running as that account; process credentials are not human presence or trusted-code
identity. Neither this composition nor encrypted IPC defeats a compromised OS,
compositor, keylogger or already released plaintext. Production remains disabled.

### Native request/counter/prompt composition (2026-09-16)

The opt-in `native-linux-core-attempt-composition-evidence` feature now joins
the [retained native intent](../crates/secure-endpoint/src/integration_evidence/native_unlock_context.rs)
to a [private attempt owner](../crates/secure-endpoint/src/integration_evidence/native_unlock_attempt.rs).
Configure one independently admitted `NativeAuthenticationAttemptServiceV1`
through `NativeProfileSupervisorV1::configure_unlock_attempt_service`, then the
existing sealed prompt/worker/exec artifacts and selected desktop. Configuring
a prompt without the service refuses in this mode. Normal launchers/GTK remain
unchanged, and the root ledger is present only in the separate test feature.

The live owner, not a GUI field or caller callback, supplies the request digest,
source-derived UID and original deadline. One worker creates and consumes the
thread-bound counter client. Only its retained join result can complete this
private prerequisite, under an additional pre-dispatch Instant/BOOTTIME budget
that later polls cannot renew. The source/account/child/intent checks run again
before the result is consumed and the prompt is spawned. Loss spends the attempt;
no retry, refund, public success Boolean or synthetic permit is accepted.

Trade-off: a dedicated cooperative thread preserves live native-source polling,
but bounded proc/crypto calls are not forcibly preemptible. Cancelled borrowed
futures leave its handle in the supervisor. Explicit cleanup keeps polling the
join, preserves failure/deadline observations, and discards late results.
Whole-owner abandonment can detach unfinished work; it is never represented as
joined cleanup. This is consistent with the documented
[Rust join-handle lifetime](https://doc.rust-lang.org/std/thread/struct.JoinHandle.html).
A separately admitted helper process would be needed for an independently
killable execution boundary; no such guarantee is inferred from a thread.

The [actual private-root tests](TESTING.md) require debit-before-prompt, source
refresh while the counter is held, cancellation/account/lock/storage/source/
child-loss fencing, exact joins and direct child reaping, cooldown/expiry refusal
and retained post-debit charges. Their held prompt does not authenticate: joining
this prerequisite to the real encrypted GTK/PAM flow remains separate. Even
there, trusted input/private output, installed service/confinement review and
custody admission are still required. A compromised endpoint can capture input
or displayed plaintext despite encrypted IPC; no kernel/keylogger/screen-recorder
protection or production enablement is established here.

### Retained attempt client and service binding (2026-09-16)

The independent `native-linux-authentication-attempt-client-evidence` feature adds
[`NativeAuthenticationAttemptServiceV1`, `NativeAuthenticationAttemptClientV1` and
`NativeAuthenticationAttemptDebitV1`](../crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_client.rs).
It shares bounded kernel observations and the existing versioned authentication
TLS codecs, but does not enable the root ledger, credential worker or PAM. No
native supervisor accepts these observations yet; normal launcher/GTK stay unchanged.

The service descriptor must come from independently trusted local configuration.
It retains a root-owned directory that other accounts cannot modify and one
strict root-owned socket basename. Connection uses the pinned directory descriptor;
no ambient discovery, abstract service endpoint or symlink is accepted. Metadata is
checked before/after connect and through the exchange, but is not proof of service
code provenance. A connection-writable socket does not make its parent writable.

Kernel root credentials, a retained pidfd opened before the fresh TLS response,
bounded process-status checks and exact per-packet credentials fence ordinary
spoofing, sender forwarding and process death. These Linux observations have
different meanings: [SO_PEERCRED is a connection-time snapshot, whereas
SCM_CREDENTIALS identifies each sender](https://man7.org/linux/man-pages/man7/unix.7.html);
[pidfds retain process identity and expose termination](https://man7.org/linux/man-pages/man2/pidfd_open.2.html).
The client does not depend on privileged reads of root namespace links. It pins
its own process/thread, full credential sets and namespaces; the root's existing
peer admission checks namespace equality. Restricted proc visibility fails closed,
not through a weaker fallback. Socket activation/forwarded root workers are not
supported: the selected service must own both listener and sending connection.

This batch supersedes the previous expected-context constructor description.
`begin_encrypted_peer_debit` takes only the socket and original deadline. The root
accepts one well-shaped encrypted correlation digest and charges the kernel UID;
it does not approve native intent. The client retains its request, validates the
post-sync encrypted reply and sends the exact confirmation. Once closed, it may
return one non-cloneable debit observation. `consume_matching` also checks its
original deadline and local owner/account, but does not establish the provenance
of supplied comparison inputs. Closure alone proves neither debit nor root receipt
of the confirmation. Abandonment, failure or an uncertain result never refunds.

The future native owner must derive both scope and account from its retained live
source and consume the concrete result once, with fresh before/after checks, before
attempting credentials. Bounded crypto/proc work still needs off-loop execution,
retained cancellation and late-result retirement. Service work caps, confinement,
privileged deployment, actual human input/private output and custody remain open.
The [31 actual namespace groups](TESTING.md#retained-authentication-attempt-client-2026-09-16)
are component evidence, not login acceptance or qualified independent review.
Root/OS/keylogger/screen-recorder compromise is not solved by IPC encryption.

### Encrypted attempt request/debit (2026-09-16)

The independent `native-linux-authentication-attempt-channel-evidence` feature
adds [`NativeAuthenticationAttemptChannelV1`](../crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_channel.rs).
The root-side owner consumes an independently admitted connected descriptor,
expected context digest and original deadline. Those supplied binding inputs are
not proof of a native request, admitted program, account name or human presence.
The protocol has an actual synthetic subprocess client in tests, not an installed
or production client. Normal launcher, credential and GTK features do not inherit it.

Fresh public certificates and a nonce are exchanged under the existing retained
kernel-peer checks. Every received packet, including ciphertext, must carry the
original sender's credentials; namespace, pidfd, socket and deadline fences remain.
The existing fixed authentication TLS profile pins both process-local identities
and binds both lanes to the canonical public bootstrap transcript. Bootstrap and
application records have distinct attempt-channel/request domains; this does not
add a new cipher or configurable crypto profile. The existing exporter construction
is grounded in [TLS 1.3 exporters](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5),
not a claim that possession of a certificate establishes application authority.

Only the control lane may carry the exact expected encrypted context request.
The kernel UID selects the ledger record. A debit transition is spent before
storage work, and a fresh confirmation nonce is disclosed only in an encrypted
reply after synchronization. The same live peer must echo that nonce and context
inside TLS. Completion/error closes the connection and zeroizes owned context;
no nonce, receipt object, password or unlock permit is returned. Success is a
once-only Boolean observation, not authorization that can be copied into login.

Both earlier clocks cover issuance through confirmation. Ciphertext is limited
to 4 KiB per packet; each direction has cumulative 128-packet/128-KiB bounds.
Backpressure retains the exact queued ciphertext without resending accepted bytes
or charging the byte budget twice. Missing/malformed context cannot charge;
loss after a debit keeps the charge and never yields a successful confirmation.
Storage/proc/crypto work is not preemptible and must remain off live GUI/native
supervision. Per-connection limits do not replace service-wide admission limits.

The missing client/native-owner integration must still derive the expected
context from the retained actual request, reconcile the kernel UID with admitted
login1/NSS/PAM identity, enforce once-only credential admission and continuously
cancel on source/request loss. A trusted root service, deployment/confinement,
private-output/input admission and custody remain unimplemented here. Encryption
does not protect plaintext from an admitted endpoint, keylogger, compositor or
compromised OS/root; the local chat prototype remains plaintext and loopback-only.
See [exact execution evidence and exclusions](TESTING.md#encrypted-authentication-attempt-request-2026-09-16).

### Kernel-bound account debit (2026-09-16)

The ledger now exposes `begin_peer_debit`, returning the non-cloneable
[`NativeAuthenticationAttemptPeerV1`](../crates/secure-endpoint/src/integration_evidence/native_authentication_attempt_peer.rs).
Its future root service must supply an exclusively owned, independently admitted
connected Unix SEQPACKET descriptor. This component does not discover a listener,
install a service, authorize caller code, change privileges or inspect passwords.
Only a fresh public bootstrap challenge/echo travels on this connection; it never
carries a password, native request, context digest, key, private data or permit.
Application/credential IPC must still use the separately admitted encrypted path.

Connection credentials alone are a snapshot, not proof of the current sender.
The implementation enables per-message credentials, retains a pidfd before issuing
the challenge, and requires its fresh response to have the expected PID/UID/GID.
This follows the distinct connection-snapshot and message-sender semantics in
[Linux Unix sockets](https://man7.org/linux/man-pages/man7/unix.7.html). No caller
account selector is parsed. Root, common overflow, mixed observed identities and
cross-user/time/PID-namespace callers refuse. Pinned proc-directory reads are
bounded; PID/TGID/NSpid and all four UID/GID values must match. A same-UID process
or privileged sender is not thereby proven to be the admitted application.

The pidfd and socket are checked before and after observations and synchronization;
a dead process cannot be substituted by reopening its numeric PID. PID reuse alone
does not satisfy the new challenge and retained-handle checks. The broker's own
PID namespace is rechecked too. See [pidfd lifetime semantics](https://man7.org/linux/man-pages/man2/pidfd_open.2.html).
Wrong roles/versions/nonces, short/extra/duplicate records, unexpected descriptors,
truncation, changed socket flags and missing credentials close the owner. Received
descriptors are drained and closed even on refusal.

`poll_debit` returns pending or observes exactly one synchronized charge of the
kernel-derived UID. It closes the bootstrap on success or error; there is no
wire-level authorization reply or reusable grant. The exact earlier Instant and
BOOTTIME budget are retained into storage, not resampled at the debit boundary.
No refund follows cancellation, peer loss or an uncertain outcome. Proc/storage
calls are byte-bounded but not preemptible; they must stay off live GUI/native
supervision. Service-wide connection/work limits are still a deployment concern.

The missing service must bind its encrypted request, current native/logind/PAM
account and one live operation to this debit, retain cancellation and consume the
result once before attempting credentials. A copied success Boolean cannot do
that. Same-UID code can exhaust the account's budget; this does not claim general
PAM throttling or protection from a compromised OS/root/clock/display. No normal
launcher, GTK, credential feature, native unlock or production path is enabled.

### Durable account attempt storage (2026-09-16)

[`NativeAuthenticationAttemptLedgerV1`](../crates/secure-endpoint/src/integration_evidence/native_authentication_attempts.rs)
is a separate privileged-broker storage building block, behind
`native-linux-authentication-attempt-evidence`. No normal or credential feature
inherits it. It cannot run inside the deliberately unprivileged prompt/worker;
no daemon, caller-admission protocol, service deployment or authentication join is
implemented by this type. Root ownership is namespace-relative, not proof of host
privilege, trusted deployment or a fresh human.

The future broker must independently select one canonical protected persistent
directory, not a user-supplied path or per-profile directory. The type consumes a
directory descriptor and checks root real/effective/saved IDs, root ownership,
0700 directory/0600 singly linked regular files, a local ext-family/XFS/Btrfs
filesystem family, and retained process/user/time-namespace identity. The filesystem
list excludes tmpfs/network/overlay storage but does not approve mount options or
prove device durability. Root ownership must also be backed by protected ancestors
and deployment policy; a descriptor alone does not establish that provenance.

Explicit provisioning creates one non-root UID record exclusively. Charging never
creates, repairs or resets missing/corrupt state. A canonical bounded record stores
only UID and two clock values; its SHA-256 checksum detects damaged encodings, not
hostile privileged rewriting. A new root-owned directory would be a different
ledger, not a permissible reset. No credentials, content keys, session capability,
state path or raw I/O diagnostic is recorded or logged.

Each operation independently opens the retained directory and takes a nonblocking
exclusive lock, retaining it through all checks and synchronization. A duplicate
descriptor would share the same open description and therefore would not serialize
independent owners; the implementation deliberately reopens instead. Linux locks
are advisory, so root-only storage permissions and a trusted broker remain essential.
See [Linux flock semantics](https://man7.org/linux/man-pages/man2/flock.2.html).

The provisional policy debits at most once per UID per 30 seconds of trusted
REALTIME, with no refund on success, error, cancellation, crash or lost response.
The record and its directory are synchronized before success, for provisioning
and each debit. Mutation failure permanently poisons that owner. Corruption,
clock rollback, overflow, unavailable state or an expired original deadline refuses;
there is no "start fresh" recovery branch. A five-second BOOTTIME upper budget can
only shorten the caller's deadline; suspend does not renew it. Filesystem calls
are not preemptible: a future broker
must isolate this I/O from live UI/native supervision. File and directory syncing
are distinct requirements, not a power-failure test; see
[Linux fsync semantics](https://man7.org/linux/man-pages/man2/fsync.2.html).

[Tests](TESTING.md#durable-authentication-attempt-ledger-2026-09-16) establish
process restart/kill and concurrent-owner behavior with synthetic namespace root.
They do not establish hardware crash durability, cross-reboot clock correctness,
rollback resistance, real broker confinement or a system-wide PAM lockout policy.
The future broker must authenticate the actual account/caller, charge before every
attempt, bind one debit to one live operation and consume its result once. A copied
UID or `Ok(())` is not authority. No new process privilege, installed policy or
private-output/native-unlock admission follows; compromised OS/input/display and
already released plaintext remain separate threat surfaces.

### Native credential composition (2026-09-16)

The separate namespace-only `native-linux-core-credential-composition-tests`
feature combines the existing context-test and authentication-prompt selections.
The foundation guard admits only that exact combination and forbids other features
from inheriting it. Default and normal parent/GTK entry points remain unchanged.

This test path drives the actual retained request through the existing encrypted
credential surface and worker, using only synthetic PAM/account data. A fixed
fixture rendezvous after inner authentication and checked worker reaping lets the
native source/account/storage change before the outer observation is available.
No runtime constructor, authentication backend, success setter or production
permit is supplied by that rendezvous. The positive path must consume the exact
outer check once and deliver an encrypted Unavailable refusal to the chat peer.
The actual repeat request also refuses without another prompt or PAM transaction;
this tests the local one-attempt limit, not persistent cross-process throttling.

This addresses the gap between separate request-lifetime and credential-process
tests. It does not admit trusted input/private output, authenticate repository
custody, provide persistent throttling or defeat a compromised kernel, compositor,
input method or same-user process. See the
[composition observations and limits](TESTING.md#native-credential-composition-2026-09-16).

### Retained native credential prompt (2026-09-16)

Combining the existing explicit native request-context and authentication-prompt
features exposes `NativeProfileSupervisorV1::configure_unlock_prompt`, callable
only before its one-shot run. It retains independently authorized sealed prompt,
worker and confinement-helper code, explicit trusted desktop selection and PAM
artifact pins. It does not discover code, approve installed policy or accept a
caller-supplied account, request context, deadline, password or success report.
Normal launcher/GTK feature graphs and constructors remain unchanged.

The actual selected request supplies its checked login1 account and private
challenge/session digest. An Instant sampled before the checked BOOTTIME remaining
duration creates an earlier prompt deadline; later setup never renews the original
core allowance. Native, source, exact child and request fences run around prompt
spawn/poll/result observation. The concrete prompt owner is retained immediately
after spawn, before any fallible post-spawn check, and lives outside borrowed run
or cleanup futures. Only one attempted spawn is available per supervisor, including
failed setup. Reconfiguration/post-start configuration fences the supervisor.

Supervisor/borrow cancellation closes the chat core before retiring its owned
resources. A prompt's own protocol/clock failure can self-fence earlier. Its
exact direct-child wait remains retained; cleanup polls do not
block cooperative source/selected-owner joins. The first two-second prompt stop
deadline includes earlier internal guard cancellation, cannot be reset by repeated
waits, and late/error observations cannot become timely success. Ordinary supervisor
cleanup also retains its original five-second limit. These are local reaping/join
observations, not descendant quiescence, GUI privacy or erasure certificates.

Even a fresh matching, once-taken prompt account check only produces an Unavailable
refusal here. It does not unlock custody or expose a private view. A same-context
digest cannot replace live ownership, independent trusted input/output admission,
repository authentication or persistent attempt throttling. A trusted desktop
pathname is still an explicit assumption, not compositor attestation. A compromised
OS, same-UID code, input method or display can observe passwords/plaintext despite
encrypted pipes; a fresh supervisor/process can bypass this local attempt bound.

The new held-child fixture never opens the display, checks a password or starts a
PAM worker. Its evidence covers source-bound routing, cancellation and actual direct
child reaping, not acceptance of the complete authentication composition. See the
[scoped checks and limitations](TESTING.md#retained-native-credential-prompt-2026-09-16).

### Source-bound native session account (2026-09-16)

In the explicit native Unlock-context feature, the source adapter now pins the
session account Name alongside UID and the existing session incarnation. login1
defines Name as the session user's name and User as its UID/object-path pair
([upstream interface](https://wiki.freedesktop.org/www/Software/systemd/logind/#sessionobjects)).
The adapter uses its already authenticated same-owner GetAll reply; it introduces
no ambient environment, GUI username or independent NSS lookup in the core loop.

Name is a fixed 64-byte maximum exact-case description, using the existing
prompt/PAM ASCII input restriction. Missing, mistyped, malformed and changed
names refuse without normalization or fallback; unsupported OS account spellings
remain unsupported. The private membership-context hash uses a new domain version
and length-delimits the name. The reply also carries a structured name/UID pair,
checked against the exact child's credentials and retained by the actual monitor
and request. Neither description nor hash is an authentication permit, and neither
is exported to the GUI or logs. No source or request deadline is renewed.

This adds account-change detection within checked native request context, not the
full authentication join. The credential worker still independently checks NSS
before/after PAM; no real account was queried here. Captured-account prompt
routing, explicit trusted-output binding, persistent throttling, exact fresh
result consumption and actual custody/native unlock remain unfinished.
[Adversarial evidence and limits](TESTING.md#source-bound-native-session-account-2026-09-16).

### Native pre-authentication Unlock context (2026-09-16)

`native-linux-core-unlock-context-evidence` separately opts the existing
owned-child profile driver into retaining an accepted request's native context.
Only a child explicitly constructed with session Unlock-intent handoff can
publish work. Normal parent/GTK features and ordinary constructors remain
unchanged; this feature does not pull in PAM or start a prompt.

The source adapter hashes its actual admitted login1 owner/UID, graphical-session
path/ID/incarnation, child PID/UID and lifecycle revision/epoch after the existing
guarded membership and deadline checks. Strings are length-delimited. Refreshes
must preserve the same context. No renderer or external caller supplies those
properties. This is a private description of checked membership, not a signed
attestation, authorization token or proof of exclusive display ownership.

The retained request is joined through exact core/Rc identity and the registry's
exact-owner watcher to the actual native selected facade. A weak native binding
does not extend its lease. The request-specific digest combines that source
context with the original checked core challenge; a copied digest has no authority.
The same supervisor rechecks the binding around protocol work. Core cancellation
retires the record; source, process, owner, storage or deadline uncertainty fences
the driver. Original request/query/source/cleanup deadlines do not restart.

The pending operation still has no success path. Prompt result consumption,
admitted account-name binding, persistent attempt throttling, actual repository
custody identity and trusted private-output admission remain unfinished. Selecting
a pinned configuration does not authenticate its ciphertext or open its keyring.
No real account, PAM configuration, desktop or privileged policy was exercised.

These checks reduce cross-request, cross-core and stale-session confusion. They
do not protect plaintext/password input against a compromised trusted OS,
keylogger, compositor, screen recorder, same-UID debugger or privileged reader.
Encrypted pipes protect a different boundary. See the
[execution evidence](TESTING.md#native-pre-authentication-unlock-context-2026-09-16).

### Retained core Unlock intent (2026-09-16)

The separate session feature `linux-core-unlock-intent-evidence` adds an explicit
core/owned-child mode for retaining one actual encrypted empty Unlock request.
Existing constructors and normal endpoint/GTK/launcher features stay unchanged.
[`CoreUnlockIntentV1`](../crates/secure-client-session/src/core_unlock_intent.rs)
is issued once, only after Accepted publication, for the exact retained request
and selected registry attachment. It is nonduplicable and contains no password,
authentication-success setter, lifecycle grant or private view. The fresh random
challenge must not be sent to the GUI or logged; a copied challenge is not authority.

The ticket independently checks original request storage, the exact weak registry
watcher, process/time namespace and original 30-second BOOTTIME request deadline.
Taking it or reading remaining time does not restart that allowance. Lock,
SelectProfile and Detach retire it before admitting their own work; their refusal
does not restore it. Consumer cancellation/refusal requests Unavailable; existing
view-generation rules can instead report Stale, never success. Abandonment,
expiry or uncertain ownership fences the core. Cancelled
tickets retained after terminal ACK or core loss keep individual bounded memory
charges until their last handle drops. No fixture permit enters this path.

This is not the native operation admission. Registry selection is not custody
identity, view generation is not native lifecycle revision, and the ticket does
not read unpolled child/source/peer events. The eventual trusted consumer must
retain and continuously check those owners and bind the admitted OS user/session,
native selected profile, lifecycle epoch and private-output boundary into the
exact prompt operation. Fresh-result expiry, one-time consumption and native
unlock still require integration. The broader authentication contract's maximum
does not extend this existing 30-second client/core request deadline.

The [request evidence](TESTING.md#retained-core-unlock-intent-2026-09-16) uses real
encrypted pipes and synthetic registry bookkeeping. It authenticates no account,
opens no keyring/repository and proves no human consent or trusted display.
The new owned-child constructor is compile/API-shape checked, not yet exercised
with an actual child. This work does not mitigate a compromised OS, keylogger,
screen recorder or privileged memory reader; transport encryption does not
remove those endpoint trust assumptions. Production remains disabled.

### Inherited credential process (2026-09-16)

The separately opt-in
[`NativeAuthenticationPromptProcessV1`](../crates/secure-endpoint/src/integration_evidence/native_authentication/prompt/parent.rs)
now owns an independently authorized sealed prompt executable and its encrypted
configuration/result channel. The normal
[`wobbegong-authentication-prompt`](../crates/secure-client-gtk-control/src/bin/authentication-prompt.rs)
entrypoint has no fixture selector, scripted input, marker files, CLI backend or
success callback. It requires `linux-gtk-authentication-prompt-client`; ordinary
chat/profile/launcher features do not inherit it. This supplies process entry and
transport, **not the retained native-operation admission or unlock consumer**.

There are two encrypted Wobbegong hops: parent to prompt, and prompt to the
existing PAM worker. Both reuse the existing authentication TLS engine with fresh
keys, attempt/challenge values and transcript bindings for each hop. Disjoint
bootstrap and encrypted application domains prevent treating the direct worker
as the prompt. No TLS profile, dependency version or production gate changed.
The approved OS-internal `pam_unix`/`unix_chkpwd` pipe exception is unchanged.

The parent supplies three already-authorized sealed ELF owners, the explicitly
trusted desktop selector, an admitted username, reviewed PAM pins, context digest
and earlier deadline. Self-computed artifact hashes convey these owners' exact
bytes, not release or execution authority. Public bootstrap carries certificates,
random transcript binding and exactly four pipe plus two sealed public-executable
descriptors. Exact sender credentials, CLOEXEC receipt, counts, framing and
descriptor types remain checked. The username, policy/configuration and result
are encrypted; no password returns to the parent. There is no network listener.

The [inherited entry](../crates/secure-endpoint/src/integration_evidence/native_authentication/prompt/entry.rs)
consumes the process's one attempt and hardens it before keys or GTK. It requires
no extra arguments, cwd `/`, null output, only validated `WAYLAND_DISPLAY`, exact
inherited descriptors and the actual parent credentials/pidfd. Parent-death
SIGKILL and original BOOTTIME/time-namespace checks remain active. Descriptor
inventory precedes acquiring its retained clock descriptor. The shared worker
entry still requires an empty environment and its original four-right protocol.
Sealed worker/helper bytes are revalidated against the encrypted pins before
spawning. Only the private entry can share its already-hardened process fence;
another public broker constructor cannot restart the ceremony.

The inner password/account check is bound to this exact outer attempt's digest,
not merely a reusable caller context. After actual inner completion and checked
worker cleanup, the prompt consumes that check, sends its result and awaits the
single retirement ACK. The parent requires ACK drainage and the exact prompt's
zero exit/reaping before exposing a once-taken `NativePromptAccountCheckV1`.
Matching its context is not proof of live intent, human consent or lifecycle
freshness. Admitted prompt code and its loader/toolkit remain trusted; arbitrary
malicious admitted code could lie about its own computation.

The original attempt is capped at 120 seconds, startup at five and each terminal
retirement at two; progress never renews these limits. The actual executable
rechecks entry state around bounded nonblocking GTK dispatch and retains the
surface through direct-worker shutdown. Trusted callbacks and OS calls are not
preemptible. Cancellation closes channels and requests immediate termination;
SIGKILL can preempt inner cleanup, and parent shutdown proves only direct prompt
reaping, not all-descendant/helper quiescence or secret erasure. Drop is not a
cleanup-success witness. Direct selected-desktop exec is not descriptor
confinement: the trusted loader runs before the entry refuses surplus FDs.

Encryption protects the interprocess records, not compromised endpoints. The
name-selected Wayland connection is not a pinned secure-attention channel;
keyloggers, screen recorders, accessibility/input services, hostile admitted
code, a compromised compositor or privileged OS/kernel remain threat surfaces.
The one-process/one-attempt rule costs new process/TLS setup and prevents local
reuse, but does not provide restart-persistent throttling. Installed executable/
policy admission, real user presence, retained intent/login1 revocation and
private-output fencing are still prerequisites for native unlock.

See the [owned synthetic evidence](TESTING.md#inherited-credential-process-2026-09-16):
14 new inherited-entry cases, the previous 15 GTK cases and 17 broker/PAM cases.
The separately built normal prompt was exercised for cancellation/expiry only;
successful scripted input used the fixture, not a real human. No host credentials,
installed PAM policy, ambient desktop, normal launcher or production gate changed.
Next is the retained live-intent/lifecycle/private-output join and persistent
throttling, then independent encrypted endpoint workflows.

### Dedicated GTK credential surface (2026-09-16)

The separately opt-in
[`GtkAuthenticationPromptV1`](../crates/secure-client-gtk-control/src/authentication_prompt.rs)
now owns the actual hardened broker and drives its encrypted, supervised PAM
transaction. It is a library surface, **not an independently admitted broker
executable or human/unlock permit**. Default/normal profile-client features
exclude it. GTK initializes only after the broker's single-threaded entry,
hardening and worker spawn; the PAM worker stays separate and single-threaded.

The window has fixed public text, no account/profile/context labels or private
messaging output. `GtkPasswordEntry` has reveal/undo disabled, password purpose
and private input hints. A bounded [UTF-8 edit mirror](../crates/secure-client-gtk-control/src/authentication_prompt/secret.rs)
receives borrowed GTK insertion/deletion events without using plaintext widget
getters. It preserves exact character positions and rejects NUL/oversized/invalid
edits without truncation. At most 511 UTF-8 bytes are accepted; empty submission
is terminal. The mirror's fixed allocation and transferred value have zeroizing
owners. The mirror is not memory-locked, and GTK/input-method/OS temporary copies
are not proven erased or non-pageable.

Clear/submit replaces the GTK password buffer rather than merely deleting text:
the inspected GTK 4.22.4 deletion implementation moves the terminator but can
leave old bytes beyond it. Releasing the old secure buffer lets its finalizer
erase that allocation; this does not erase another holder's retained copy.
The checked gtk-rs insertion callback borrows text, whereas its ordinary
plaintext getter would create an additional owned string. The GUI stack remains
trusted endpoint code, not a protection boundary against hostile in-process code.

Controls enable only after actual broker readiness and mapping on the selected
display. Readiness, submission and completion retain display/widget/state checks;
setters are followed by checks so nested cancellation cannot restore input.
One submission transfers a zeroizing password to the real broker, not a callback
claiming success. A fresh one-shot timer rearms after work at five milliseconds;
it never renews the original broker deadline or rearms a terminal surface.
This is cooperative scheduling, not preemptive cancellation or erasure.

Cancellation clears input, cancels the broker and retires the surface. Window
and deliberate display closure do the same. An explicit header is retired before
display disposal; GTK window destruction alone retained decoration widgets.
Closed GDK displays have already disposed their signal handlers, so later owner
Drop must not disconnect the obsolete handler again. The actual fixture first
exposed these cleanup assertions; only the corrected clean runs count as passes.
Abrupt compositor/process failure can bypass Rust cleanup and is not represented
as orderly surface retirement. Always retain the owner through checked exact
direct-child `shutdown`; Drop alone is not successful cleanup evidence.

The result is the broker's existing single-use `NativePasswordAccountCheckV1`,
not authentication of a requesting application or a live operation. Public
programmatic GTK tests demonstrate the boundary explicitly: a UI event or a
matching context digest does not establish human intent. The caller must retain
the real intent/lifecycle supervisor and cancel on source, lock or suspend loss.
This integration is still missing, as are independently admitted broker
entry/bootstrap, persistent throttling and private-output/native-unlock binding.
Name-selected Wayland is the existing trusted-desktop model, not a pinned
authenticated display channel. No protection from a compromised compositor,
input stack, keylogger, screen recorder, privileged OS or kernel is claimed.

The [15-case evidence](TESTING.md#dedicated-gtk-credential-surface-2026-09-16)
uses only public dummy passwords and isolated synthetic PAM/headless Wayland.
No host policy, account, real password, privileged deployment or production gate
changed. Only local lockfile dependency edges were added; versions are unchanged.
Next is independent broker admission and the live-intent/lifecycle/private-output
join, before creation/recovery/unlock and independent encrypted endpoint workflows.

### Authentication broker process boundary (2026-09-16)

The existing opt-in broker now enforces its own
[process boundary](../crates/secure-endpoint/src/integration_evidence/native_authentication/process.rs),
instead of relying solely on an embedding caller to harden it. This does not
provide a separately admitted broker executable, trusted prompt or unlock permit.
The normal launcher, GUI, worker/PAM implementation and production gates are unchanged.

The first constructor call consumes the process's one-attempt entry, even if
arguments, deadline or later setup fail. Before generating keys or spawning the
worker, it requires the original single main thread, nonroot matching real/
effective/saved/filesystem UID and GID, no observed tracing, and zero inheritable,
permitted, effective and ambient capabilities. A bounded 16 KiB procfs status
read rejects missing, duplicate, malformed and oversized required fields.
Dumpability is disabled and both core limits lowered to zero. That unprivileged
process cannot raise the hard limit again; it must exit after the attempt.

Broker operations recheck identity, privilege state, the initially observed
`no_new_privs`, dumpability and core limits before and after sensitive work.
Detected loss retires transport and requests exact-child termination. Restoring
the settings cannot revive the failed owner; cleanup remains callable. The
earlier deadline is not reset by hardening, repair or another constructor call.
Inherited `no_new_privs` is neither disabled nor newly forced; the fixed PAM
helper's existing deployment restrictions remain separate.

After successful spawn, the separately trusted UI/graphics stack may create
threads, up to a conservative 256-thread process limit; broker calls must remain
on the original main thread. This permits later graphical initialization without
making the PAM worker multithreaded. It does not authenticate thread code or
isolate secrets from other code in the broker. The one-process/one-attempt rule
costs a fresh admitted process for every ceremony, and disabled dumpability/core
files restrict ordinary debugging. It is not restart-persistent rate limiting.

These are cooperative, point-in-time checks, not continuous OS enforcement.
Hostile code can change and restore settings between checks; privileged OS
inspection, a compromised kernel, keylogging, screen recording and a compromised
prompt/compositor remain outside the protection. Transport encryption does not
remove plaintext from the participating endpoints. No process-hardening result
is fresh-human, intent, lifecycle or private-output admission.

See the [isolated native evidence](TESTING.md#authentication-broker-process-boundary-2026-09-16).
The next join is an independently admitted credential surface outside the chat
renderer, followed by retained live-intent/lifecycle/private-output binding and
persistent throttling. Real accounts, policy installation and privileged
deployment still require their separate approval.

### Supervised authentication worker (2026-09-16)

The separately opt-in `native-linux-authentication-worker-evidence` now joins
the [broker](../crates/secure-endpoint/src/integration_evidence/native_authentication/broker.rs),
[dedicated worker](../crates/secure-endpoint/src/bin/native-authentication-worker.rs),
authentication TLS profile and actual fixed-service PAM transaction. This is a
candidate password/account observation, **not a fresh-human or unlock permit**.
Normal launcher/GUI features do not inherit it. Dependency versions, existing protocol
versions and production gates are unchanged.

The broker takes independently authorized sealed worker and confinement-helper
artifacts, an admitted username, independently reviewed fixed policy digests,
an immutable operation-context digest and the earlier deadline. It generates
fresh attempt/challenge values internally and owns the exact direct child.
The helper closes surplus descriptors before final worker exec; its own loader
still requires trust. The worker refuses argv/environment, non-root cwd, wrong
stdio, surplus descriptors, unexpected parent credentials or lost parent pidfd.
Here “root cwd” means `/`, not root privilege: the worker must run nonroot.
Permanent PAM process hardening happens before keys or credentials are received.
The worker also arms and rechecks parent-death SIGKILL, closing the registration
race with parentage/pidfd observations. Abrupt death of the creating parent
thread therefore does not rely on the worker returning from a blocked PAM call;
this is not descendant/helper teardown or protection from a hostile kernel.

Public bootstrap carries only bounded certificates, attempt/challenge/transcript
metadata and four CLOEXEC FIFO rights, with exact kernel sender credentials.
Keys are generated separately after exec. The transcript binds the operation
context, username, policy digests, parent start/deadline and time namespace; the
password is excluded from that digest and travels only in the encrypted request.
One `READY`, one credential request and one checked-result/retirement-ACK exchange
are allowed. There is no configurable backend or success-injection callback.

The original deadline is capped at 120 seconds and transferred to a retained
BOOTTIME/time-namespace fence; startup has five seconds, result retirement at
most two. Progress cannot renew them. The caller must still cancel on actual
lifecycle/intent loss: this component is not wired into login1 or a prompt.
It cannot reconstruct earlier suspend/intent history from a caller's `Instant`.
PAM/NSS/filesystem calls and a descheduled parent are not preemptible here.

After an authenticated result, the broker seals input and drains only its queued
retirement ACK through the existing bounded output-retirement engine. It does
not reinterpret an arbitrary transport error as success. The worker exits zero
only after consuming that ACK. A once-taken, non-cloneable
`NativePasswordAccountCheckV1` is available only after local ACK drainage and
successful exact-child exit/reaping, while the original deadline remains live.
Errors/cancellation close transport and request exact-child termination; checked
cleanup remains mandatory. This proves neither descendant/helper quiescence nor
the PAM binding's unreported `pam_end` outcome.

The embedding broker must itself be separately admitted and hardened before
receiving a password. That broker process and trusted graphical prompt are still
missing; the chat renderer must never call the credential API. A context digest
can be invented by a caller and is not intent or human admission. Restart-persistent
throttling, fresh-human/one-use native-intent completion, private-output fencing,
real policy installation and privileged deployment remain separate work.
Transport encryption cannot defeat compromised broker/worker memory, keylogging,
screen capture by the trusted desktop, hostile same-user control, privileged OS
inspection or a compromised kernel. The password/account observation grants no
new native, release or production authority.

See the [actual synthetic join evidence](TESTING.md#supervised-authentication-worker-2026-09-16).

### Authentication-worker transport (2026-09-16)

The independently opt-in [authentication transport](../crates/secure-client-channel/src/authentication.rs)
and [Linux pipe owner](../crates/secure-client-channel/src/linux_authentication.rs)
provide the encrypted channel primitive for a future admitted broker/credential
worker. They do not reuse GUI protocol authority or change the existing v1/v2
wire profiles. Neither the endpoint PAM feature nor the normal launcher/GUI
enables this new profile. Dependency versions and runtime production gates stay
unchanged; the new network support is test-only private descriptor delivery.

The profile keeps the existing exact TLS 1.3 cipher/key-exchange policy, mandatory
mutual certificate checks, exact peer-leaf pins, full handshakes, bounded framing
and no resumption, early data, key logging or system trust. It adds:

- Server name `wobbegong-authentication.invalid` (not a network destination).
- ALPNs `wobbegong-authentication-control-evidence/1` and
  `wobbegong-authentication-data-evidence/1`.
- Exporter labels `EXPORTER-Wobbegong-authentication-data-v1` and
  `EXPORTER-Wobbegong-authentication-pair-v1`.
- Context `attempt[16] || challenge[32] || context_sha256[32]`; each supplied
  field must be nonzero. The data exporter uses this context. The control
  exporter uses `data_exporter[32] || context[80] || role[1]`, with broker=3
  and worker=4.
- A 154-byte first record: ASCII
  `org.wobbegong.authentication.tls-pair.v1`, byte 1, context[80], role[1],
  control exporter[32]. Both authenticated lanes must receive the expected
  peer-role record before any opaque application record can be released.

The local issuer has separately named broker/worker constructors, independent
fresh roots/leaves and private keys retained only in the generating process.
Certificate names are not an authorization oracle: the enclosing broker must
establish the provenance of the exact public pins. Caller-supplied matching
context can be invented or reused; the transport neither computes its digest
nor authenticates its meaning. No accepted-result schema, replay-consumption
ledger, worker executable admission or fresh-human permit is provided.

The Linux owner retains the existing five-second BOOTTIME transport pairing,
queued-output and retained-input limits, FIFO/descriptor checks, bounded queues
and before/after callback fences. This clock starts at transport construction,
not the earlier ceremony start. It cannot interrupt a blocked PAM call. The
future parent must retain its earlier absolute deadline, watch lifecycle loss,
kill/reap the exact admitted worker and validate/consume the exact result once.
Reserved control capacity alone is not a cancellation protocol.

The next join remains the separately trusted credential surface plus admitted
short-lived PAM worker and operation-bound completion. Passwords must stay out
of the chat renderer; real policy installation and privileged deployment still
require separate approval. Transport encryption does not protect plaintext
inside a compromised OS, display server, credential worker or keylogging/input
path. The [owned-process tests](TESTING.md#authentication-worker-transport-2026-09-16)
use only fixed public dummy messages and cannot satisfy human admission.

### Fixed-service PAM transaction candidate (2026-09-16)

The separately opt-in `native-linux-pam-transaction-evidence` feature adds
[`NativePamWorkerV1`](../crates/secure-endpoint/src/integration_evidence/native_pam.rs).
It performs a single fixed-policy password and account check; it is **not a
worker executable, trusted prompt, fresh-human receipt or unlock permit**.
Normal launcher and GUI features do not inherit it. Production stays disabled.

Before receiving a credential, the consuming worker owner rejects root/set-ID
identities, nonzero active/permitted/inheritable/ambient capabilities, tracing
and multiple threads, then permanently disables ordinary dumpability and both
core-file limits. It rechecks the same PID, saved/real/effective IDs, observed
`no_new_privs`, process status and hardening settings. A failed environment
check permanently retires the owner. It never disables inherited
`no_new_privs`; the real set-ID helper may consequently be unavailable.

The username must match current OS UID resolution, not just caller input.
The retained fixed policy is revalidated along with process state, cancellation
and the earlier original/120-second monotonic deadline before and after PAM work. A
nonempty, NUL-free password of at most 511 bytes can answer exactly one
echo-off callback. Username prompts, messages, binary/radio prompts, retries,
no-prompt success, changed final username/service, expired accounts/passwords
and asynchronous continuation refuse. Both `pam_authenticate` and `pam_acct_mgmt`
must succeed with `DISALLOW_NULL_AUTHTOK | SILENT`; no credential refresh,
password change or PAM session is opened. Checks after PAM destruction cannot
revive a cancelled or expired attempt. All exposed errors are content-free.

The candidate pins the safe-interface crate
[`pam-client2` 0.5.5](https://docs.rs/crate/pam-client2/0.5.5) (upstream
author metadata: Christoph Grenz and Eddie Billoir / LeChatP;
MPL-2.0 metadata) without its CLI/default features. Its locked FFI dependency is
[`pam-sys2` 1.0.2](https://docs.rs/crate/pam-sys2/1.0.2) (author metadata:
Florian Wilkens, LeChatP and Hakurei Reimu; MIT OR Apache-2.0 metadata).
No upstream source is modified. Public archive SHA-256 values are
`407daa00f98b05147dbbaa6d2f6bce574e76794fa4952a5b38764681a23dde5f`
and `63e07ea89c210813e1a48fc32cb358ba693aae8ca70163461e22d11f1884bf1d`,
respectively. These are integrity observations, not independent provenance,
license-compatibility or release approval. The FFI build uses shipped Linux-PAM
bindings and links system PAM libraries; its optional binding-generation path
(which fetches upstream source) is not enabled. The runtime refuses a compiled
non-Linux-PAM ABI. Exact optional Linux `nix` user lookup reuses version 0.29.0.
The dedicated two-rule service does not inherit the distribution's wider login,
MFA, access-module or attempt-limiting stack. One attempt per process is not
rate limiting across restarts: reviewed broker throttling and policy acceptance
remain required before real deployment.

Source review found important limits: the constructor may leak its handler on
initialization failure, so the handler is secret-free until construction
succeeds; the password remains in a separate zeroizing owner until then.
The wrapper copies responses into `CString` and C allocations without erasing
every copy, and does not report `pam_end` failures. A separately admitted worker
must exit after either outcome; a parent must observe termination/reaping.
This is not a comprehensive binding audit or an erasure guarantee. Arbitrary
modules and their binary conversations are outside this fixed-policy candidate.

PAM, NSS, filesystem work and destruction remain synchronous and cannot be
interrupted by this library. A separately admitted parent must enforce process
lifetime, descriptor confinement, loader/library provenance and exact cleanup.
It must also observe lock/suspend/session loss and revoke the attempt; a
monotonic clock alone is not suspend-aware human-presence evidence.
The trusted prompt and authenticated encrypted Wobbegong input/output channels
remain unimplemented joins. A successful password/account check does not prove
current human consent, bind an operation, or protect a compromised OS/display
from keylogging, screen capture or memory reads. File snapshots are not atomic
with PAM loading. Real installed-policy/helper acceptance, hardware/desktop
trust, qualified review and fresh advisory checks remain unverified.
See the [synthetic and process evidence](TESTING.md#fixed-service-pam-transaction-2026-09-16).

### Retained PAM policy preflight (2026-09-16)

The separately opt-in `native-linux-pam-policy-evidence` feature adds
[`NativePamPolicySnapshotV1`](../crates/secure-endpoint/src/integration_evidence/native_pam_policy.rs).
It is a read-only provider prerequisite, **not a PAM binding, trusted prompt,
authentication receipt or unlock permission**. No normal launcher/GUI feature
inherits it. No new dependency, unsafe FFI or installed service is added.

Its only service is `/etc/pam.d/wobbegong-local-auth-v1`, with exactly these two
LF-terminated lines, no extra options, comments, includes or fallback:

```text
auth required /usr/lib/security/pam_unix.so
account required /usr/lib/security/pam_unix.so
```

The module and `/usr/bin/unix_chkpwd` must match independently reviewed SHA-256
pins. Newly calculating hashes from installed/downloaded files does not establish
review or execution authority. Fixed directory traversal retains read-only,
CLOEXEC, non-symlink handles and requires root ownership/group with no group/other
write access. Files must be singly linked: policy mode 0644, module 0644/0755,
helper 04755/06755. Unsupported distro layouts or service absence refuse; there
is no `other`, vendor-directory, login-service or `/etc/pam.conf` fallback.

The snapshot retains all parents and files, then rechecks original directory and
file identities, permission metadata, exact policy bytes and artifact hashes.
Module/helper reads are capped at 16/4 MiB, with 16-KiB chunks and an EOF probe;
short reads are supported. Failure permanently drops the snapshot rather than
reopening a replacement. No path, descriptor, digest, password or raw I/O error
is returned in diagnostics. The [adversarial test scope](TESTING.md#retained-pam-policy-preflight-2026-09-16)
uses synthetic files only, not installed authentication policy.

Limits remain explicit: root ownership is namespace-relative, and these are
sequential observations, not atomic protection of future PAM loading. They do
not establish module behavior, compiled helper selection, libpam/loader/library
provenance, process/display admission or resistance to hostile root. They are
byte-bounded, not latency-bounded. The future isolated worker must retain and
recheck policy evidence under its own original ceremony/cleanup deadlines, check
the final PAM user and account status, and refuse null/cached/unsupported results.
Review the safe PAM binding and trusted credential surface before wiring them;
do not add a generic caller-supplied success callback. Installed policy and any
privileged deployment still require separate approval. The complete fresh-human
provider, one-use native admission and independent encrypted workflow remain open.

### Approved OS-local PAM exception (2026-09-16)

After reviewing the credential-path trade-offs and endpoint-compromise limits,
the user approved one narrow exception: a reviewed Linux `pam_unix` module may
send the account password to its standard `unix_chkpwd` helper through their
OS-local anonymous pipe without cryptographic encryption. The kernel, reviewed
PAM components and separately admitted authentication surface are trusted for
that operation. This is an accepted design boundary, not an implemented provider
or a claim that the complete credential path is encrypted.

The exception does **not** cover Wobbegong-owned interprocess channels, network
traffic, a password relay through the chat renderer, arbitrary PAM modules or
helpers, argv/environment values, public sockets, discovery, logs or files.
If the trusted prompt and authentication worker are separate processes, their
Wobbegong-owned credential channel still needs authenticated encryption and
exact peer admission. There is no caller-supplied plaintext permission, unlock
override, fixture receipt or new production-enable flag.

The accepted threat model distinguishes local component compromise from OS
compromise. A different unprivileged application must not gain credentials or
authority merely by sharing the login user. Conversely, this software does not
promise secrecy from a hostile kernel, privileged host, compromised input/display
stack, or a recipient copying already released plaintext. Encrypting the PAM
pipe would not repair a compromised prompt or verifier. A chat-renderer compromise
can expose its released messages and exercise its allowed commands even when
all IPC is encrypted; key separation does not replace core-side authorization.

Provider implementation and acceptance must establish:

1. **Reviewed policy and provenance.** A fixed service and allowed module/helper
   policy, with no unreviewed include, cached/SSO shortcut, caller-chosen service
   or permissive fallback. Check the authenticated final user and account status;
   refuse null credentials and unsupported/expired-account outcomes. Do not open
   a login session or change a password as a fallback. Deployment of installed
   PAM policy or a new privileged component still needs separate authorization.
2. **Credential and process isolation.** A separately admitted authentication
   component owns entry and the PAM conversation; the chat renderer never sees
   the password. Review descriptor inheritance, process-inspection/core-dump
   exposure, secret-buffer lifetime, helper admission and cleanup. Separate
   process names or equal UIDs do not prove isolation. The chat core stays
   unprivileged. Do not claim complete memory erasure or screenshot prevention.
3. **Fresh, one-use authority.** Bind the actual result to the retained admitted
   user/session, core/attachment, profile/custody, operation/immutable target,
   lifecycle epoch and fresh challenge. Keep the original ceremony, intent and
   consumption deadlines; successful password checking is not blanket consent.
   Lock, suspend, idle, cancellation, target change or peer/provider loss revokes
   pending authority; resume never automatically unlocks.
4. **Independent failure evidence.** Test wrong/changed users, disallowed policy,
   missing/replaced helpers, leaked/unexpected descriptors, failed/cancelled
   authentication, stale/duplicate completions, deadline expiry and bounded
   child cleanup. Test fresh human success separately from synthetic module or
   fixture success. Neither may become a public success-injection path.

This decision resolves the earlier credential-transport approval blocker only.
No PAM policy is installed and no credentials are requested by this change.
The actual provider, trusted prompt, private-output fences, core/GUI integration
and independent encrypted endpoint workflow remain unfinished. The normal client
stays locked and production gates stay closed until their own prerequisites are
implemented and verified. See the [decision verification](TESTING.md#approved-local-pam-boundary-2026-09-16).

### Fresh-authentication credential-path investigation (2026-09-16)

The owned creation, explicit pending recovery and configuration-promotion joins
are implemented as evidence APIs; see the [latest recovery results](TESTING.md#owned-pending-creation-recovery-2026-09-16).
They still cannot supply fresh-human authorization. The next provider investigation
identified a concrete conflict with the original encrypted-credential-hop
contract. This investigation preceded the explicit approval recorded above.

Local public metadata reports Linux-PAM 1.7.2. In that upstream version,
`pam_unix` creates a pipe, starts `unix_chkpwd` and writes the password bytes to
the helper's standard input. The helper reads them to perform verification.
That hop has no cryptographic encryption. This is source/API evidence, not
binary attestation or a finding that kernel-local pipes are public network
traffic. [PAM module source](https://raw.githubusercontent.com/linux-pam/linux-pam/v1.7.2/modules/pam_unix/support.c),
[helper source](https://raw.githubusercontent.com/linux-pam/linux-pam/v1.7.2/modules/pam_unix/unix_chkpwd.c).

Encrypting Wobbegong's own ceremony-to-core channel would not encrypt that
internal PAM hop. Do not silently call the resulting end-to-end credential path
encrypted. The practical recommendation is a **narrow, explicit trusted-OS
exception** for this local PAM interaction, while retaining encrypted Wobbegong
IPC and peer traffic. This reuses the Linux account rather than requiring new
hardware or a separate password vault. The user subsequently approved only the
scoped exception above; no installed policy, privilege change, provider acceptance
or mandatory hardware follows from that decision.

Approval of that transport exception would not approve an installed PAM policy.
Before implementation, review the specific service/modules and trusted ceremony
surface, then retain these requirements from the admission contract:

- A new isolated authentication transaction for the admitted OS user and exact
  operation; no cached authorization, existing keyring unlock, arbitrary service
  name or renderer-provided success receipt.
- Refuse null credentials, compare the final PAM user with the admitted identity,
  check account status, and never invoke password-changing/session-opening APIs
  as a fallback. PAM behavior depends on the configured policy, and the user
  established during authentication can differ from the initial value.
  [Authentication API](https://github.com/linux-pam/linux-pam/blob/v1.7.2/doc/man/pam_authenticate.3.xml).
- Keep credentials outside the chat renderer, argv, environment, discovery and
  logs. Bind the result to the retained challenge, peer, profile, target and
  lifecycle epoch; consume it once under the original deadlines.
- Bound attempts and worker lifetime; test cancellation, policy/user substitution,
  stale/duplicate results and lock/suspend/peer loss. Synthetic modules establish
  harness behavior only, never actual human-authentication acceptance.

No credential/account read, authentication attempt, helper execution, policy
installation, PAM binding, runtime edit or product enablement occurred. The current
approval permits the next provider work, not completion of the broader product
objective by declaration. [Investigation evidence](TESTING.md#fresh-authentication-credential-path-investigation-2026-09-16).

### Owned configuration promotion (2026-09-16)

The endpoint's separately combined initialization/launcher evidence selection now
offers a concrete private-file/registry coordinator. It loads the exact shared
launcher syntax, holds a permanent advisory writer-lock sidecar, constructs the
actual registry itself and retains its unselected attachment. No raw registry
configuration, external receipt, generic initializer callback or success flag is
accepted. Fixed actual endpoint operations and same-attachment checks precede
the only `open-existing` publication path.

Creation first syncs/publishes `resume-initialization`, so a caller interruption
cannot leave a configuration that instructs it to create a second identity. A
ready-empty initialization and an existing-identity reconciliation are separate
explicit operations, never fallback branches. Incomplete native creation is not
yet recovered by this coordinator. The original capped deadline covers native
work and both configuration transitions; cancellation fences ownership.

Publication holds all parent descriptors, checks the exact old inode/metadata/
bytes and lock identity, syncs a fresh private staging file, atomically replaces
the exact configuration, syncs the directory, then checks current bytes/ownership.
Only the selected intent changes. No error path deletes or rolls back a name;
an error can follow a successful rename and must not be called an unchanged file.
The lock coordinates provisioning writers, not arbitrary same-user software;
metadata rechecks are not atomic compare-and-swap against hostile root/same-UID
path mutations. These are bounded cooperative operations, not hard real-time or
physical-power-loss guarantees. See the [execution record](TESTING.md#owned-configuration-promotion-2026-09-16).

The normal launcher does not expose this coordinator or inherit initialization.
Fresh-human authorization, private output, normal-core integration and production
admission remain unresolved. Existing desktop/executable authority stays separate.

### Existing-identity outcome reconciliation (2026-09-16)

The separate initialization feature now includes a fixed
`reconcile_native_profile_v1` path for an identity that exists after an interrupted
caller outcome. It consumes explicit `ResumeInitialization` ownership, restores
existing roles/history with real custodied keys, retires private/native resources
and returns the same unselected in-memory `OpenExisting` owner. Its storage
wrapper has no commit or create method. Missing, empty or unauthentic state never
falls back to a new genesis; original pins, ownership and deadlines still apply.
Native journal recovery can resolve the original pending transaction, not invent
a replacement endpoint operation. The initialization path still refuses an
already installed identity and requires its own generation-two commit.

This supplies the interruption-recovery join needed before durable configuration
promotion. It does not implement that promotion, a human-authentication provider,
private-output admission or any new normal-client command. The ordinary launcher
feature does not enable this API. See the [executed scope](TESTING.md#owned-initialization-reconciliation-2026-09-16).

### Owned first-device identity initialization (2026-09-16)

Separate `native-linux-profile-initialization-evidence` now composes fixed owned
creation/initialization through the repository's private native-storage owner.
An unselected attachment reserves its explicit ready/pristine continuation slot;
no configuration getter or caller success receipt is introduced. The fixed
endpoint flow uses existing entropy and cryptography, authenticates restored
identity/device roles with custodied keys, drops the private roles and awaits
native retirement before returning the same unselected attachment. The storage
owner admits only one canonical genesis shape; it does not itself validate
endpoint ciphertext or authenticate a person. Its existing-style synchronous
key callback is trusted Rust, not a plugin/provider sandbox.

Original deadlines and all pinned slots remain checked across async boundaries;
cancelled borrowed operations revoke the registry even while their storage owner
is retained. No automatic retry, deletion, replacement or generic rebind follows
uncertainty. The `OpenExisting` result is only in-memory storage intent. No
installed configuration rewrite, normal-core dispatch, GUI command, fresh-human
permit or private-output admission is added. Normal launcher/lifecycle features
do not transitively enable this new feature. These missing joins remain required
before user-facing onboarding, then the independent encrypted endpoint workflow.
See the [source contract](../crates/secure-repository-linux/README.md#owned-first-device-initialization-2026-09-16)
and [execution evidence](TESTING.md#owned-profile-identity-initialization-2026-09-16).

### Owned empty-repository transition (2026-09-16)

The repository's separate, default-off `profile-creation-evidence` feature now
lets a consuming unselected attachment create one explicitly new empty custodied
repository. A private native-storage witness binds only its still-held created
file to the original descriptor-held topology; no path refresh, caller receipt,
callback or raw configuration/repository export is added. Native writer and
cooperative bus-name release precede returning the same unselected owner with
`ResumeInitialization` intent. This does not install a first-device identity.

Cancellation, observed scope/topology loss, original capped deadline expiry and
uncertain completion revoke the registry and retain uncertain state, without
automatic deletion, regeneration or retry. Rechecks precede the mutating native
service requests after asynchronous setup; already-sent requests and blocking
filesystem work are not retroactively cancelled. The enclosing owner must keep
driving or cancel the future. Other configured slots remain checked throughout.

This low-level Rust seam is deliberately not enabled by the endpoint, normal
parent or GUI features. The locked profile facade still has no create/unlock
dispatch and no fresh-human/private-output authority. A reviewed operation-bound
admission and first-device identity/init completion join are still needed before
exposing onboarding through that facade. Restore/replacement rebinding is not
implemented by this new creation-only transition. See the
[source contract](../crates/secure-repository-linux/README.md#owned-empty-repository-creation-2026-09-16)
and [execution evidence](TESTING.md#owned-profile-repository-creation-2026-09-16).

### Explicit native parent composition (2026-09-13)

The new nondefault `wobbegong-native-profile-launcher` composes the dedicated
client with explicit private configuration, independently authorized local-build
digest and trusted-desktop acknowledgement. A retained pre-readiness owner now
carries both fixed-system source/controller handles across cancelled readiness
and failed child spawn, then transfers only into the existing exact-attachment
supervisor. Refusal closes the core before native teardown; partial/late/failed
joins remain observable and cannot renew the original stop deadline.
See [operator inputs, ownership and limits](NATIVE_PROFILE_LAUNCHER.md).
This is source/build-level parent composition, not installed profile provisioning,
actual desktop acceptance, fresh-human/private-output admission or a production
gate. Earlier references to a missing installed launcher remain unresolved.

### Dedicated encrypted profile client entry (2026-09-13)

The opt-in `wobbegong-encrypted-profile-client` executable now composes the
checked renderer-startup bootstrap entry, explicit standard-GTK Wayland display,
owned profile surface and cooperative main-context dispatch. It has no fixture
controller, compiled socket/case, completion marker or automatic profile action.
The existing surface drives encrypted Report/Accepted and later operations;
local peer/display/storage retirement terminates this process's dispatch loop.
The surface retires before its owned display is closed. Exit zero means only
local retirement, not successful Detach, GUI Quiesced or supervised cleanup.

This is a dedicated client process, not an installed launcher. Its parent must
independently authorize the executable bytes and logged-in desktop, deliver the
existing bootstrap and retain the exact child/native-source supervision. Direct
trusted-desktop spawn still checks surplus descriptors rather than providing
descriptor confinement. No standalone command-line profile/path input, release
authority, real desktop authentication or private-output permission is added.
See [the exact source and test scope](TESTING.md#dedicated-encrypted-gtk-profile-client-2026-09-13).
Installed artifact/profile/desktop selection and the full encrypted independent-
endpoint workflow remain unfinished; all production gates remain disabled.

### Selected first-release display model (2026-09-12)

The user selected **standard GTK on an explicitly trusted logged-in Wayland
desktop** for the first Linux release. This supersedes the exact-connected-fd
provider/adoption requirement in the older display-handoff sections below.
Custom GTK, a five-right display offer and independent compositor attestation
are not prerequisites of this selected route. They remain a deferred, separate
design, not claims made by the trusted-desktop profile.

The trusted launcher supplies one bounded absolute `WAYLAND_DISPLAY` selector
to `spawn_authorized_trusted_desktop_peer`. The dedicated child claims
`from_inherited_trusted_desktop_bootstrap` before GTK/threads/additional fds,
then `open_trusted_desktop_wayland_v1` restricts GDK to Wayland and calls normal
GTK initialization once. The environment is cleared before adding that one
variable; relative paths, dot components, controls, non-ASCII paths, extra
variables (including `DISPLAY`, `WAYLAND_SOCKET`, renderer/debug selectors),
and mismatched/repeated initialization are refused. This narrow initial syntax
does not cover every valid desktop pathname. No runtime environment mutation,
failed-init workaround, private FFI, X11 fallback or toolkit fork is used.

This is explicitly **name-based selection**, not socket pinning or compositor
authentication. It trusts the logged-in desktop, same-user environment and
graphics stack with displayed pixels, including the possibility of path
replacement before connection. A successful GTK connection or mapping does
not attest a compositor, authorize a private view or authenticate a human.
The embedding launcher must make that trust decision; a selector constructor
does not make it. No actual ambient/user desktop is exercised by the tests.

The separate legacy empty-environment entry and confined exec helper are
unchanged, with no automatic downgrade between profiles. The new direct spawn
profile retains surplus-fd refusal, not descriptor confinement. It preserves
the v1 four-FIFO bootstrap, TLS IPC, exact-child/source supervision, original
deadlines, lock/revocation fencing and closed production gates. No display name
is appended to bootstrap/application records or emitted into logs. Display
closure/default-display mismatch retires the existing surface; reopening,
switching backends or reusing old readiness is not an automatic recovery path.

Implemented scope is reusable launch/entry/GTK initialization plus integration
with the existing owned-headless profile fixture. Installed launcher selection,
attachment-bound readiness acceptance, fresh operation-bound authentication,
private-output fencing, packaging and production review are still unfinished.
The synthetic fixture's markers remain test observations, not production permits.

The GTK profile surface now routes ordinary window-manager/Close-button closing
through its existing single Detach exchange when idle. Repeated close events
preserve that request and its original clocks; actual Unacknowledged view and
applied terminal receipt are still required before local orderly retirement.
Nonterminal busy work and failed connections close immediately without claiming
successful Detach. Explicit owner close/Drop retain their immediate semantics.
This joins a normal UI operation to existing encrypted teardown; it does not
admit a display/provider, human, private view or production command.
[Ordinary-close evidence](TESTING.md#ordinary-gtk-profile-window-close-2026-09-12).

The selected-profile facade now also has a borrowed `wait_for_cleanup` seam.
It synchronously stops its workers while retaining their exact handles and
independent results across cancelled observation futures. Its first five-second
deadline cannot renew, and first success requires both actual joins and an
exclusive checked binding on time. Observation never gives away the selected
lease; consuming detach must still recover the same unselected attachment
before that deadline. The retained supervisor now carries this same ownership
through its pending selection/startup/switch/detach futures as described below.
[Current evidence scope](TESTING.md#retained-selected-profile-teardown-2026-09-12).

`NativeProfileSupervisorV1` now retains the original attachment and exact
bootstrap source/controller outside borrowed one-shot run and cleanup futures.
Unpolled and active run cancellation close the core before stopping workers;
resumed cleanup observations retain pending handles and independently retired
join results. Each observation interval is bounded but cannot renew the first
stop's cleanup deadline. Timely `Joined`, `JoinedAfterDeadline` and sticky
`CleanupFailed` remain distinct; errors can still have pending resources, and
only timely checked cleanup can accompany orderly run success. Reuse never
restarts application work. The consuming methods below reuse this implementation
but retain their cancellation-ownership limitation; choose the retained owner
when cleanup must remain observable afterward.

The supervisor additionally has one private selected-owner retirement slot.
Its non-cloneable registration is reserved before selected workers are started;
fixed-system startup puts both controller and source handles in the facade
before awaiting readiness. Cancelled operation futures transfer that facade's
actual handles, binding, partial results and original deadline into the slot.
An active reservation prevents premature completion, and a stopped slot never
permits replacement. Normal successful detach releases the registration only
after both joins and recovery of the exact unselected attachment. There is no
generic worker registry, external completion input or public state constructor.

Current `Joined` covers direct-child reaping, both bootstrap workers and the
selected worker pairs constructed by this run. Failure on one selected join
does not skip the other; failures and late observations stay latched even after
the completed selected facade is destroyed. Descendants, GUI Quiesced, display
admission and fresh-human/private output remain unresolved. No observation value
is a permission or serialized receipt.
[Current evidence scope](TESTING.md#supervised-selected-worker-retirement-2026-09-12).

The optional consuming profile-supervision methods
`drive_owned_profile_attachment_and_shutdown` and
`drive_owned_profile_attachment_with_renderer_startup_and_shutdown` additionally
own the bootstrap guard and controller. Their private controller channel must
match and the controller must be locked/live before application driving. After
the existing checked child exit, local core closure precedes source revocation
and controller cancellation; both actual worker handles must join within one
fixed cleanup-only deadline. Source cleanup errors and worker panics cannot be
hidden by an orderly child exit. Unpolled or active cancellation closes the core
first, but Drop still only requests cooperative cleanup. Consumed worker owners
are not returned on failure; keep the `LocalSet` running and retain the child
attachment for checked reaping. No general descendant, physical-erasure or GUI
Quiesced guarantee follows. [Current verification scope](TESTING.md#joined-profile-bootstrap-shutdown-2026-09-12).

The optional profile-handoff driver now returns a one-shot `ClientProfileExitV1`
only after completed native Detach, exact terminal ACK, sealed output drainage
and exact successful direct-child reaping under the original deadline. At sealed
intake it stops creating bootstrap membership queries and drains any existing
query while withholding final output. Source revision/epoch, active owner,
lock/sleep/idle and the original core epilogue remain checked through final exit.
Local core/storage ownership closes before the result is issued. The borrowed driver does not
join the bootstrap guard/controller or establish descendant cleanup, Quiesced,
display/human admission or production authority; those obligations remain owned.
[Checked-exit evidence](TESTING.md#checked-profile-child-exit-2026-09-12).

The profile core now seals input after completed Detach bookkeeping, the exact
successful terminal ACK, retirement of all requests and queueing of all core
responses. Its irreversible output-only epilogue writes only pre-existing
records, never processes buffered/new input, and retains the completion-derived
five-second deadline. Pending write failure still refuses; full local writes
followed by GUI closure can finish without an immediate EOF-triggered kill.
The native child/source reactor continues polling throughout. Ordinary diagnostic
driving still reports `SourceLost` on child exit. Profile driving adds the checked
local result described above, not a Quiesced or complete worker-cleanup receipt.
[Output-retirement evidence](TESTING.md#detach-output-retirement-2026-09-12).

The optional profile-handoff mode now admits terminal Detach through an exact
Accepted-bound ticket. Native orchestration drains the old selected-source
monitor and joins its native/source tasks before returning the same unselected
registry owner. Further commands are permanently refused. The remaining
encrypted epilogue is bounded to five seconds from checked work completion and
reports only `Unacknowledged`; it is not full child/worker cleanup or `Quiesced`.
Bootstrap/child supervision persists through the epilogue. Installed display
admission and fresh-human/private output remain unimplemented.
[Detach verification](TESTING.md#terminal-profile-detach-2026-09-12).

The optional GTK surface now joins **Detach and close** to that existing path.
It latches local intent before queueing, retires selectable references and
requires the exact Unacknowledged view plus the correlated applied retirement
receipt before its fixed completion projection and local close. It never treats
ACK queueing as receipt or re-enables controls after detach intent. A completed
mapping poll also closes locally rather than leaving cached Mapped state when
GTK timers are not dispatched. Source-only selected/unselected fixtures retain
actual child ownership with continuous parent driving through local retirement
and exit, checking native source release separately. This is not general child/worker cleanup,
Quiesced, display admission or permission for private actions.
[GTK terminal evidence](TESTING.md#gtk-terminal-detach-2026-09-12).

The optional GTK profile refresh now releases its prior list references through
the existing checked GUI-peer/client owner. One outstanding release at a time
keeps invalidation/receipt ordering explicit; no fresh list or selectable choice
appears until retirement completes. This does not detach the selected native
profile, delete its files, admit a display or authorize private output.
[Refresh evidence](TESTING.md#profile-refresh-reference-retirement-2026-09-12)
is separate from the missing provider and fresh-human prerequisites below.

The [private owned-connection GTK experiment](../testing/gtk_owned_display/README.md)
now supplies a proposed public C constructor in an isolated GTK source build,
not in upstream GTK or the application. Descriptor/refusal/reentrant-close
evidence passed, but default-renderer mapping is intermittent and a diagnostic
caught SIGSEGV in Mesa Gallium. Fixed test phases now localize normal failures to
window realization; source/instruction and mapping evidence strongly supports
unchecked NIR allocation failure near the fixture's address-space limit for the
captured crash. Early two-CPU controls passed while 4-GiB controls failed;
later two-CPU repetitions also included a crash, so they are not stable acceptance;
neither changes the normal cases or admits a resource policy. Headless rendering
does not itself prevent host graphics-device probing. A supported lifetime-safe
toolkit choice, stable
rendering and installed compositor authority are therefore still unresolved.
No table entry below is promoted by the patch.

The later proposed `gsk_renderer_require_cairo_for_display_wbg_v1` API adds
toolkit-owned automatic-renderer policy in that same private build. It seals
before realization callbacks and selects Cairo for subsequent windows/popovers
without consulting the GPU candidate loop; realization failure is fatal, not
GPU fallback. All seven named Cairo cases passed three repetitions under the
original caps and empty environment. The combined campaign passed 33/35 because
the two default-renderer cases still crashed. Primary corrected the refusal
test's numeric-FD reuse assumption and the popup's full-window anchor; neither
correction changes the application ownership contract. The popup shares a frame
clock with its parent, while its own native renderer and synthetic raster are
checked separately. This is not per-surface physical presentation, peak-resource
or general graphics-device isolation evidence. Explicit context creation,
complete media fidelity, callback-driven loss and fatal-realization controls
remain separate obligations. No supported dependency choice, Rust binding,
runtime display handoff, installed compositor or fresh-human authority follows
from the private result. See [current execution evidence](TESTING.md#explicit-private-gtk-cairo-policy-2026-09-11).

The subsequent [construction-callback batch](TESTING.md#cairo-construction-callbacks-2026-09-12)
reproduced and corrected stale automatic-renderer publication after a public
surface-reference callback destroyed the surface or closed its display. Policy
seals before the reference acquisition; the private factory now pins and
revalidates before realization and before publication. Cancellation returns
NULL without GPU fallback or policy reset. The new controls passed three times
each in a 42/44 campaign; both original default-renderer crashes remain failures.
These nonmapped public-factory checks use attach=FALSE and cannot stand in for
attached GTK callback-loss, forced-realization-failure or supported-toolkit
acceptance. No table entry or production authority is promoted by this fix.

The later [candidate transcript helper](SECURE_CLIENT_DISPLAY_HANDOFF_V2.md#implemented-byte-binding-checks)
computes the exact Offer hash, validates the Reply's association/hash and checks
Ready against the length-prefixed transcript. It is a stateless byte relation,
not a supervised handoff: no rights, provider, clock, successor TLS suite or
one-use state is present. It does not promote any table entry below. Pinned
Wayland Cairo attachment has no public synchronous callback seam; do not claim
attached-failure coverage from the earlier public pre-realization controls.

The separate [display-v2 transport](SECURE_CLIENT_DISPLAY_HANDOFF_V2.md#separate-successor-transport-profile)
now supplies fixed successor TLS selection and two-lane exporter binding of the
attachment, grant and supplied transcript. It has no public v1 conversion or
Ready acceptor. A separate opt-in `LinuxDisplayPipeOwnerV2` now constructs that
profile over four consumed FIFO ends, with the unchanged pipe/clock/queue rules
and transport-local pairing deadline. It does not receive a display right or
replace the earlier original parent deadline. Its borrowed wait-only wakeup
requires outer revalidation before active progress; readiness is not admission.
[Pipe-owner scope](SECURE_CLIENT_DISPLAY_HANDOFF_V2.md#separate-linux-pipe-transport-owner).
Real TLS and pipe tests reject mixed versions and mismatching
context; caller-supplied context still needs association with the actual public
bootstrap and retained child/provider. This advances encrypted transport, not
the missing installed-provider/toolkit or original-deadline/once-only live join.
No display or native authority is promoted by a transport pairing result.

The separate [certificate/claim exchange owner](SECURE_CLIENT_DISPLAY_HANDOFF_V2.md#separate-certificate-and-claim-exchange-owner)
now binds exact supplied Offer/Reply certificates and computed transcript to
fresh v2 pipes, under a clock captured before its own identity generation. It
checks one encrypted Ready claim, rejects duplicate/wrong-direction/data input,
and never clears that clock or returns an admission token. Its wait-only join
rechecks the original exchange clock before active work. This is not yet the
earlier parent attachment clock, an actual sent-packet/five-right witness or
child/provider/display readiness acceptance. No finish/extraction/dispatch API
exists; all live supervision and installed-provider/toolkit obligations remain.

| Part | Current evidence | Still required |
| --- | --- | --- |
| Transport credentials | Opt-in pair issuer; additional `LocalTlsIdentityV1` generates each peer's keys locally and exposes only public certificates | Authorized executable/session provenance and reviewed production trust provisioning |
| Executable bytes | Opt-in `LinuxClientExecutableV1` retains bounded, digest-checked sealed bytes; test child executes that copy after source substitution | Independent artifact authorization, trusted launcher, interpreter/library and graphical-session admission |
| Direct-child ownership | Opt-in `LinuxClientChildV1` fixes no-argument sealed launch and owns bootstrap/pidfd/wait state; actual helper tests cover stop/drop and foreign-reaper refusal | Verified embedding/reaper/privilege policy, GUI-session and native-lifecycle join |
| Final-client descriptor confinement | Separate opt-in authorized helper closes bounded surplus descriptors before direct sealed-peer exec; helper and its loader are trusted and initially inherit fds | Installed helper/loader authorization and integration with the actual GUI/session launcher; not sandboxing |
| Same-session observation | Opt-in endpoint guard checks and continuously supervises an owned child's membership using its existing login1 connection, source and pinned session incarnation; separate attachment driver joins protocol/cleanup ownership | Actual renderer/display admission and native dispatch joins |
| Child/bootstrap/core ownership | Opt-in `LinuxClientAttachmentV1` owns one child, bounded public exchange, pinned TLS and diagnostic core under the original startup deadline; now joined to logind | Admitted peer/bootstrap trust; actual renderer/display and native authority |
| Renderer-side protocol owner | Opt-in `LinuxGuiPeerV1` claims the fixed inherited parent/bootstrap, generates local transport keys and owns bounded encrypted requests/views; GTK diagnostic binding and owned mapping observation are implemented | Reviewed display handoff, installed parent/peer/loader provenance and native admission |
| Encrypted channel | Pinned mutual TLS 1.3, independent control/data pipes, suite exchange and bounded request/view owners; actual child diagnostic exchange | Admitted GUI/core launch and native lifecycle integration |
| Profiles | Internal four-slot registry, fixed topology pins and exclusive attachment leases | Trusted installed slot provenance, issued GUI references and authorized creation/restore transitions |
| Fresh human authentication | Existing contract and provider inventory only | Reviewed provider, specific policy, trusted ceremony, cancellation and one-use admission |
| Native commands | Internal lifecycle/transaction methods; core API currently handles only attachment-local diagnostics | Authenticated joins, renderer clearing and end-to-end acceptance; no native command is enabled here |

## 1. Launcher ownership and process provenance

Keep the chat core, renderer and ordinary launcher unprivileged. Separate the
authentication surface from the renderer and source-only GUI test controller.
Any later privileged helper or policy installation requires its own reviewed,
narrow authority; neither a root chat daemon nor a general command executor is
an acceptable shortcut.

The launcher must own the exact admitted child lifetime, executable selection,
user and graphical-session incarnation. A GUI-supplied PID, executable path,
session string or role claim cannot establish these. Prefer owned child handles
and supported kernel process-lifetime handles; independently validate any
required UID/start-time representation, refuse ambiguity, and reap only owned
children. Replacement or restart creates a new attachment, never inherits the
old profile lease, response references or authentication result.

Artifact integrity is relative to an already authorized release or local build.
An executable's self-computed digest, HTTPS download or digest from the same
download service is not execution authorization. The existing
[carrier artifact owner](../crates/carrier-host/src/worker_artifact.rs) demonstrates
bounded, sealed staging of a caller-authorized artifact; it does not authorize
a secure GUI or its dynamic libraries. Its worker bootstrap has another domain
and must not be reused as the client credential protocol. Keep contributor and
compute machinery out of this implementation.

The client now has its own independent [pinned executable owner](../crates/secure-client-session/README.md#opt-in-pinned-executable-bytes).
It consumes an authorized open build, checks the digest over bounded positioned
reads and retains a read-only sealed memfd above stdio with CLOEXEC. It exports
only a borrowed executable descriptor, not a self-contained `Command` whose
path could outlive its owner. Raw fd/path conversion still requires the launcher
to retain that owner through exec. The actual test does so through child reaping
and proves later source-inode/path substitution cannot redirect its execution.
This implements content pinning only: authorization policy, loader integrity,
session admission and the complete launcher are still absent. No release or
native-command gate changes. [Executed scope](TESTING.md#pinned-client-executable-2026-09-10).

The subsequent [direct-child owner](../crates/secure-client-session/README.md#opt-in-direct-child-owner)
now fixes no-argument execution, cleared environment, root cwd, null output and
private bootstrap stdin. It returns cleanup ownership before fallible pidfd
acquisition, retires bootstrap on exit/uncertainty, and distinguishes checked
direct-child reaping from pending cleanup. No arbitrary caller PID or command
arguments are accepted. The test-only helper is a separate required-feature
binary, not a libtest selector embedded in a runtime launcher.

This is not complete launch admission. The embedding caller still must exclude
SIGCHLD auto-reaping and foreign waiters; later pidfd acquisition is not atomic
child creation. The test proves an observed foreign reap refuses, not immunity
to all PID-reuse races after violating that embedding contract. Unrelated
inheritable fds are not atomically confined by the direct method: its fixture
checks and refuses them only after its loader runs. Privilege/capability policy and the
actual GUI's graphical-session incarnation remain unverified. At that batch the
logind adapter bound only its own authenticated caller; the later bounded
membership check below adds no native dispatch or fresh-human permission.
[Child-owner evidence](TESTING.md#owned-client-child-2026-09-10).

The newer [pre-client-exec helper](../crates/secure-client-session/README.md#opt-in-pre-client-exec-confinement)
is a separate nondefault binary, not a multithreaded post-fork hook. Both the
helper and final peer must be independently authorized and sealed. In the
dedicated trusted helper process, bounded descriptor enumeration and closure
precede direct descriptor exec of the peer; its retained fd closes on exec.
No parent flags or shared offsets change. The same direct child remains owned
through helper refusal, final exec, protocol work and reaping. Initial spawn
success is not peer readiness or an admission receipt. The helper's own loader
initially sees inherited descriptors; this does not supply sandboxing or loader
integrity. [Current evidence and limits](TESTING.md#client-exec-confinement-2026-09-10).

The launcher must create exclusive lane endpoints, close surplus inherited
descriptors and control the child environment without forwarding credentials.
The current pipe validator proves shape, flags and distinct kernel pipe
identities, not anonymity, absence of aliases or executable provenance. TLS
credential possession likewise does not prove these process facts.

### Owned-child session membership (2026-09-10)

The endpoint's nondefault `native-linux-client-session-evidence` adds
`NativeLogindGuardV1::check_owned_client(&mut LinuxClientChildV1)`. It takes
no caller PID, session name, environment selector or permission flag. A private,
capacity-one query runs on the guard's existing connection and event stream,
with the same privileged source, session binding and lifecycle observer.
The base adapter now pins exact creation monotonic timestamp, leader, scope,
seat/VT and graphical type as well as UID, session ID and path. Missing,
mistyped or changed incarnation fields revoke the source, even if its name and
path remain unchanged. Seat decoding requires the exact `(so)` tuple shape.

Before numeric child lookup, the query checks the owned child's live pidfd and
requires a live service `ProcessFD` supplied by the authenticated bus. Bounded
procfs observations require core, service and child to use the same procfs PID
namespace; they do not establish the host's initial namespace. Exactly one
positive matching `Pid`/`NSpid` entry is required; absent, zero, negative,
duplicate, mismatched or nested entries refuse. This inference relies on the
[kernel fdinfo implementation](https://github.com/torvalds/linux/blob/v6.18/fs/pidfs.c#L165-L227),
trusted unchanged procfs resolution and the existing owned-child/reaper contract.
It is not namespace translation or defense against a compromised kernel/root.

The [D-Bus credential contract](https://dbus.freedesktop.org/doc/dbus-specification.html#bus-messages-get-connection-credentials)
allows unavailable credentials to be omitted. Missing `ProcessFD` therefore
refuses this feature; numeric PID-only fallback is forbidden. The query brackets
a fresh full snapshot with exact child-session lookups and rechecks service and
child lifetime. Applications placed in user service units may not have this
session mapping; the [login1 implementation](https://github.com/systemd/systemd/blob/main/src/login/logind-dbus.c)
explicitly distinguishes that case. It refuses rather than guessing a seat or
using a GUI-supplied session selector.

Reply production checks revision/epoch, status-channel liveness and deadlines;
consumption additionally checks the adapter, child and immediate controller-owner
lifetime. The full admission-to-consumption allowance is nine
seconds; buffered success cannot extend it or an idle deadline. The guard keeps
only a weak controller-owner reference. Error, timeout, cancellation or source
uncertainty revokes the guard and requests child stop; the caller retains the
child handle and must drive checked reaping. This is cooperative observation,
not preemption or guaranteed erasure across suspend.

Success is only a point-in-time membership observation. It neither unlocks nor
issues a native permit, attests a renderer/display connection, or installs a
permanent child watcher. No GTK/Qt renderer, TLS protocol owner, profile lease
or authentication ceremony is joined here. Actual no-key child/private-bus and
synthetic reply-lifetime tests are separated in the [execution record](TESTING.md#owned-client-session-membership-2026-09-10).

### Continuous owned-client supervision (2026-09-10)

The same nondefault feature now exposes
`NativeLogindGuardV1::supervise_owned_client(&mut LinuxClientChildV1)`.
The caller must drive this future alongside encrypted protocol work on the
running LocalSet. Following initial bounded validation, it waits 250 ms between
completed membership checks. A retained interruption future checks child pidfd,
controller ownership and idle expiry every 50 ms while scheduled, also listening
for observation/status changes during later membership queries. Observation
revision or lifecycle epoch changes terminate this attachment; ordinary status
updates cannot reset those captured bindings.

The future has no successful result or admission token. Error or cancellation
revokes the source and requests child stop, including cancellation inside a
membership query. The caller retains the cleanup owner and must drive checked
child reaping, guard shutdown and protocol/view disposal. These are cooperative
polling intervals, not real-time guarantees, suspend erasure or a background
thread that survives executor loss. The initial membership validation retains
its existing bounded query behavior before continuous polling starts.

This implements child/lifecycle supervision only. No actual renderer/display,
TLS association, production bootstrap, profile lease, authentication ceremony
or native dispatch is admitted. A composite owner joining those lifetimes is
still required. [Executed scope and limits](TESTING.md#continuous-owned-client-supervision-2026-09-10).

### Attachment lifecycle join (2026-09-10)

The separate nondefault `native-linux-client-attachment-evidence` feature adds
`NativeLogindGuardV1::drive_owned_attachment(&mut LinuxClientAttachmentV1)`.
It requires untouched startup and pins the original lifecycle revision/epoch
before initial membership validation, which precedes any bootstrap work.
Startup owner-status acknowledgement may lag at query enqueue only; success
production and consumption still require the exact acknowledgement.

The driver then advances the existing encrypted core while bounded later
membership queries are pending, waiting 250 ms between completed checks and
checking source/controller/child/idle state around each protocol step. A 5 ms
timer is cooperative, not a real-time guarantee. No task is spawned, no mutable
child/core escapes, and no native permission is returned. The future's cleanup
guard exists at construction: even dropping it unpolled revokes the source and
closes protocol/views/storage before requesting child stop. The caller retains
both owners for checked reaping and guard shutdown. An old attachment cannot
resume after revocation.

This joins lifecycle and encrypted diagnostic transport ownership, not an actual
renderer/display, installed peer/parent provenance, profile lease or fresh-human
authentication. Native dispatch remains unavailable. The actual-peer positive
exchange and controlled held-peer fault tests are distinct
[execution evidence](TESTING.md#attachment-lifecycle-join-2026-09-10).

### Renderer-side encrypted peer (2026-09-10)

The nondefault `linux-gui-peer-evidence` component now moves the peer-side
bootstrap/request lifetime out of fixture-only code. Its fixed entry claims
stdin once, validates parent socket credentials/pidfd/ongoing parentage and
non-root real/effective creator IDs, and rejects arguments, environment, wrong cwd,
non-null outputs or surplus descriptors. It owns a CLOEXEC duplicate and
replaces stdin with `/dev/null` before key generation. Post-exec inspection is
not proof that the loader never saw a descriptor; ambient capabilities and
supplementary-group policy still require independent launcher authorization.

The peer independently generates its transport identity after the checked public
offer and retains the same original startup deadline through TLS/suite/request
construction. Bounded commands receive owner-assigned attachment/sequence;
events, views and terminal retirement have parent/clock fences around each
operation. No mutable protocol/request owner, caller key or native permission
escapes. Error, callback unwind and explicit close retire all local ownership;
the peer never signals or reaps its parent. Checks do not prevent caller-made
plaintext copies or establish installed-parent authority.

This is a renderer-side protocol component, not an actual renderer. The Python
GTK and C++ Qt spikes still consume synthetic JSON and have no secure Rust
binding. Moreover, fixed empty-environment/no-argument execution, descriptor
confinement and the four-pipe public offer provide **no display handoff**. Do
not infer one from TLS or forward ambient environment/selectors to bypass this
missing design. A toolkit binding and independently admitted display connection
were the next tasks at that batch; the separate control binding below now exists,
but independently admitted display delivery remains unresolved.
[Execution and limits](TESTING.md#renderer-side-encrypted-peer-2026-09-10).

### GTK4 encrypted diagnostic control candidate (2026-09-10)

The new empty-default `wobbegong-secure-client-gtk-control` crate supplies
`GtkDiagnosticSurfaceV1::new(peer, &display)`, `present()` and `close()` over
the actual encrypted peer API. This is a diagnostic-only GTK Rust control,
not a selected product framework. It consumes one peer and a caller's existing
initialized/default display; it neither opens/authorizes that display nor adds
a launcher. No arbitrary-command, native-profile or secret-view input is exposed.
It never imports the plaintext clients or adds a testing/network listener.

The check button queues only `ExportDiagnostics`, validates the fixed single
flight through encrypted view consumption and terminal retirement, and renders
only fixed status text. Unexpected/unavailable/stale events fail closed. The
source timer bounds event work, not elapsed wall time: GTK, key issuance and OS
calls remain cooperative. Close/Drop retire its peer/timer/window without closing
the caller's display or shared event loop. Rust callback panics and sticky nested
borrow refusal retire state. The separate owned-headless test below now witnesses
weak widget retirement; clearing a label cannot prove erasure of GTK/compositor copies.

The newer `poll_mapping()` returns only `GtkSurfaceMappingV1::{Pending, Mapped}`
or a fixed refusal. It drives bounded live encrypted-peer work, then checks its
OWN window and GDK surface against the retained selected/default display. An
unrelated mapped window—even with the same title—cannot satisfy it. Peer/clock,
display or callback loss refuses even while GTK retains a mapped bit. The method
does not pump GTK, add a callback, define a mapping/readiness wire frame or
complete the core's startup clock. Its peer polling can advance existing
encrypted protocol traffic. The test bridge to the parent's in-process
notification remains
an empty fixture marker, not admitted cross-process readiness transport.
[Native mapping/decoy evidence](TESTING.md#owned-gui-mapping-observation-2026-09-10).

Correction from actual execution: opening GDK before GTK initialization aborts
in the native initialization guard, even though GDK4's Rust assertion is a no-op.
The earlier source-only proposed open/set-default/GTK-init order was incomplete.
See [gtk-rs GDK source](https://gtk-rs.org/gtk4-rs/stable/0.10/docs/src/gdk4/lib.rs.html),
[display opening](https://docs.gtk.org/gdk4/type_func.Display.open.html),
[Wayland connection rules](https://wayland.freedesktop.org/docs/html/apb.html),
and [GDK default-display handling](https://github.com/GNOME/gtk/blob/main/gdk/gdk.c).
The source-only fixture initializes with an empty backend allowlist and requires
failure with no default/open display, then enables Wayland, opens only its
compiled private socket, selects it and completes gtk-rs initialization. Native
[GTK initialization](https://github.com/GNOME/gtk/blob/4.22.4/gtk/gtkmain.c) and
[backend filtering](https://github.com/GNOME/gtk/blob/main/gdk/gdkdisplaymanager.c)
explain this tested retry sequence; it is not implemented/admitted by the binding.

GTK's Wayland opening performs synchronous roundtrips/dispatch, so it cannot
alone guarantee bounded startup cancellation or ongoing peer polling
([backend source](https://github.com/GNOME/gtk/blob/main/gdk/wayland/gdkdisplay-wayland.c)).
Before a launcher is added, define display provenance, exact selection/handoff,
substitution protection and treatment of this blocking initialization under
the original startup deadline. Do not substitute an ambient display, forwarded
environment, public socket-path proof, same-UID assumption, unsafe environment
mutation or alternate backend for admission. No documented safe gtk-rs adopted
Wayland-fd constructor was established by this review.

More narrowly, GTK 4.22.4's
[one-time environment preparation](https://github.com/GNOME/gtk/blob/4.22.4/gtk/gtkmain.c#L483-L523)
reads and removes `WAYLAND_SOCKET` and invokes an internal setter. The
[Wayland backend](https://github.com/GNOME/gtk/blob/4.22.4/gdk/wayland/gdkdisplay-wayland.c#L737-L795)
tries that descriptor, but falls back to name-based opening on failure and then
performs blocking initialization. This is not an established environment-free,
public GDK descriptor-adoption contract. We do not expose private GTK FFI, inject
environment variables, loosen the no-extra-descriptor bootstrap, or accept a
post-open socket-name check as admission. A reviewed provenance/substitution and
exact no-fallback handoff design remains unresolved.

The later source-only
[inherited GTK experiment](../testing/gtk_inherited_display/README.md) executed
that already documented mechanism on GTK 4.22.4/Wayland 1.26.0. A preconnected
stream was adopted even with its original pathname replaced by a listening decoy
before GTK initialization. The fixture mapped its own window, retained the exact
kernel socket identity and retired the window before display/descriptor cleanup.
It separately demonstrated that raw `WAYLAND_SOCKET=-1` can map a window through
name-based opening on a different connection. Mapping alone is therefore not an
adoption witness. The normal guard rejects that selector before GTK.

These nine passing native cases use a standalone fixed-Cairo C helper with an
explicit test-only environment and inherited stream. They do not extend the
application's empty-environment entry or its four distinct FIFO rights, nor expose
private GTK symbols. The earlier default-renderer SIGSEGV remains unexplained;
only the fixed software-renderer campaign passed. A post-mapping fixture teardown
abort was fixed by releasing the retained window reference before display close.
Conditional environment-based adoption is not an admitted no-fallback constructor
or proof of installed compositor provenance. Versioned delivery design, trusted
display/fresh-human authority and independent review are still required before
any private-output path. [Execution scope](TESTING.md#inherited-gtk-display-experiment-2026-09-11).

The owned attachment now offers explicit evidence-only `defer_renderer_startup`
before bootstrap and once-only `complete_renderer_startup` after live encrypted
core creation. Deferral retains its original five-second BOOTTIME deadline;
completion polls the actual core's storage/protocol checks before retiring that
deadline. Misuse, expiry and observed loss stop the child with cleanup retained.
This is a trusted caller's timing observation, not display readiness authority.
The actual GTK fixture proves independently polled timeout/cancellation while
native GDK is blocked on a silent server. It proves process stop and reaping,
not preemption inside GTK, graceful cleanup or production display authorization.
The logind driver's exclusive borrow now supports a typed, single-use in-process
rendezvous through `drive_owned_attachment_with_renderer_startup`. Its fresh
request yields a notification only after exact membership and live encrypted-core
checks. The trusted embedding must independently observe the SAME renderer;
`report_complete` only queues unit input, not permission or acceptance. The driver
checks cancellation before further protocol work and consumes completion only
behind current child/lifecycle/core/original-clock checks. It keeps supervising
afterward. No caller future/closure, PID, private payload, peer Boolean or native
authority is accepted. Dropping/restarting the driver revokes the attachment.
Actual mapped GTK is separately tested under that driver with a private synthetic
login1 service, then core-requested stop and reaping. This does not solve display
provenance or actual OS lock/suspend acceptance.
[Exact joined evidence](TESTING.md#renderer-startup-lifecycle-join-2026-09-10).

The separately test-gated runner now verifies an actual isolated Wayland window,
three encrypted diagnostic cycles, weak widget retirement and checked peer
exit. A fixed empty-file barrier stops parent protocol driving before child
finalization; it is neither native authority nor a production lifecycle solution.
Its compiled display selector preserves no-argument/empty-environment bootstrap
but provides no hostile-same-UID provenance guarantee. GTK map state is not proof
of compositor-presented pixels, and weak references are not zeroization evidence.

The later display-loss batch adds synchronous click refusal, post-notify
sensitivity checks, and renderer retirement during deliberate display closure.
Teardown keeps the loss handler through window destruction; explicit renderer
unrealization handles a nested close after removal from GTK's toplevel list.
The relevant ordering is visible in
[GTK window destruction](https://github.com/GNOME/gtk/blob/4.22.4/gtk/gtkwindow.c#L6568-L6592)
and [GSK renderer unrealization](https://github.com/GNOME/gtk/blob/4.22.4/gsk/gskrenderer.c#L329-L351).
Actual local regression runs failed before the fixes and passed afterward.

Eight case selections now distinguish deliberate local display closure from
owned compositor death. For the latter, the live child observes checked fault
injection before resuming GTK dispatch; the parent then requires native exit 1.
This tests native fail-stop behavior, not Rust cleanup: the
[GTK Wayland event source](https://github.com/GNOME/gtk/blob/4.22.4/gdk/wayland/gdkeventsource.c)
can call `_exit(1)` directly on connection failure. The test does not establish
full lifecycle cleanup, physical display trust or erasure of rendered data.

The later `parent-exit` case uses a dedicated source-only test subreaper, a
separate real core, and the GTK peer. A credentialed fixture socket passes only
a process-observation pidfd, never application data or cleanup permission. Before
core death it is not the supervisor's waitable child. The supervisor kills only
its unreaped core; kernel-confirmed live adoption then establishes independent
parent/reaping authority. This follows Linux
[subreaper semantics](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html)
and [pidfd wait semantics](https://man7.org/linux/man-pages/man2/waitpid.2.html).
GTK remains paused until that observation, checks changed parentage, resumes to
refuse requests, and exits normally after explicit widget teardown. This is not
a production ownership-transfer seam or renderer restart policy.

Next acceptance: admitted display selection/delivery/provenance and real native
lifecycle loss, parent death during startup/pending work, installed artifacts,
native profiles and reviewed fresh-human dispatch. Compilation/synthetic model
tests do not satisfy these, nor independent crypto/security, dependency/license,
accessibility, performance or release gates.
[Verification scope](TESTING.md#gtk-parent-death-and-reparenting-2026-09-10).

### Executed GTK-owned connection observation (2026-09-10)

The [source-only C experiment](../testing/gtk_display_connection/README.md)
now verifies public GTK connection observation against a private actual
compositor. A retained GDK reference encloses each synchronous native borrow;
only copied socket identity and peer credentials outlive it. Closed state is
checked before the native getter, including during GDK's close notification.
Two connections to the same peer are distinguishable, and a pathname decoy does
not alter the existing observed connection. The silent-listener case confirms
GTK opening can block and requires parent-driven cancellation.

This is deliberately not a production FFI shim or admission algorithm. GTK has
already performed protocol exchanges before its native connection can be
observed. Socket identity plus a fixture-owned live PID is not independent
provider authorization, current protocol health or physical display security.
No private view, mapping claim, toolkit selection, bootstrap change or versioned
readiness frame follows from this result.

The 0.10.3 Rust Wayland wrapper remains unadopted: its cached qdata type and
foreign-display close lifetime need resolution. The C probe does not resolve
those Rust contracts or permit private-qdata manipulation. Next work must settle
supported lifetime-safe binding and provider provenance before joining actual
display evidence to the still-exact four-pipe attachment and startup clock.
[Native cases and limits](TESTING.md#gtk-owned-display-connection-observation-2026-09-10).

### Executed public connected-stream experiment (2026-09-10)

The subsequent [isolated probe](../testing/wayland_connection/README.md) now
verifies `Connection::from_socket` in actual cached wayland-client 0.31.14 with
wayland-backend 0.3.15's Rust implementation. Its own Cargo workspace/lockfile
pins 22 registry records (six beyond the unchanged application lockfile), and
the harness refuses different Wayland versions or any resolved Wayland features.
Archive checksums, manifests/license files, relevant source and build scripts
were inspected before compilation. This is not a qualified dependency/security
review, fresh advisory scan or full MSRV execution.

A real owned headless Weston connection survives parent-side replacement of
its pathname by a decoy before probe launch. No path reaches the child and the
decoy accepts no connection. The probe's adopted descriptor retains its original
socket identity. Ten other cases exercise the exact fixed sync request, fragmented
and malformed responses, disconnects, descriptor shape, environment refusal,
original timeout, bounded irrelevant-event input and parent cancellation. Actual
child limits and checked process exits are distinguished from destructor/erasure
claims. [Native record](TESTING.md#supplied-wayland-connection-experiment-2026-09-10).

This establishes connection mechanics only. It neither constructs a GDK display
nor makes a toolkit choice, issues a display grant, changes secure bootstrap,
or joins native dispatch. Wayland buffering/dispatch can still consume unbounded
per-call work; finite input and parent cleanup tests do not prove otherwise.
Continue supported toolkit/exact-connection and independently authorized
compositor-provenance work before the proposed delivery/readiness contract.
The older next-experiment list below is its design snapshot, not an instruction
to repeat the completed connection-only experiment.

### Display handoff decision and next experiment (2026-09-10)

**Historical/deferred exact-FD alternative.** The 2026-09-12 selected display
model above replaces this section's provider/exact-transfer requirements for
the first Linux release. Its strict v1 wire refusal and the independent
fresh-human, readiness, lifecycle and endpoint-trust distinctions still apply.
The dated next-experiment list is not the current critical path.

The subsequent [candidate display handoff v2](SECURE_CLIENT_DISPLAY_HANDOFF_V2.md)
now specifies exact separate offer/reply/Ready records, typed-rights ordering,
candidate transcript bindings, ownership and failure requirements. A nondefault,
dependency-free codec implements only its untrusted syntax. No display/provider,
descriptor transfer, readiness acceptor or v1 extension follows from parsing it;
the remaining contract below is not implemented by that codec.

**Candidate contract, not an implemented display provider or framework choice.**
There are three separate obligations: authorize the display, deliver its exact
connection to the admitted renderer, and observe that renderer's readiness.
Solving descriptor adoption alone does not satisfy the other two.

| Layer | Established now | Missing before a real handoff |
| --- | --- | --- |
| Provider | Existing login1 guard pins the client session and observes lifecycle | A reviewed installed provider that authorizes the actual compositor/connection and its lifetime; session membership alone is insufficient |
| Delivery | Current public bootstrap passes exactly four protocol pipes, then closes | A separately versioned, bounded capability-transfer contract; no v1 extension by accepting extra descriptors |
| Toolkit adoption | GTK candidate opens its compiled private fixture socket by name | Public exact-connection adoption, with no reopening by name, environment-selected connection or alternate-display fallback |
| Readiness | The GTK owner checks its own mapped window and live encrypted peer | An admitted attachment-bound cross-process observation consumed under the same original deadline and lifecycle owner |

#### Supported API findings

The inspected upstream Rust Wayland documentation reports `wayland-client`
0.31.15. Its public `Connection::from_socket(UnixStream)` consumes an existing
stream; the implementation calls the backend with that stream instead of
`connect_to_env`. This is a plausible **connection-adoption experiment**, not a
constructor for `gdk::Display` or an authentication check. The URLs below track
upstream documentation; a later experiment must pin and inspect its exact source
and dependency closure rather than treating `latest` as a build input.
[Connection API](https://docs.rs/wayland-client/latest/wayland_client/struct.Connection.html#method.from_socket),
[implementation](https://docs.rs/wayland-client/latest/src/wayland_client/conn.rs.html).

GTK's public Wayland display methods expose existing compositor/display objects;
the inspected API lists no adopted-stream constructor. Wrapping a connection
in the Rust Wayland backend therefore does not make it usable by the existing
GTK control. Do not add private FFI or replace GTK merely because a lower-level
library accepts a socket.
[Public GDK Wayland display API](https://docs.gtk.org/gdk4-wayland/class.WaylandDisplay.html).

The Rust Wayland backend and system backend are distinct implementations. Cargo
feature unification can select the system backend; diagnostics normally go to
stderr unless the logging feature redirects them. Its Rust implementation also
consults debug configuration during connection creation. Therefore “does not
select a connection from the environment” is narrower than “never reads the
environment” or “cannot log protocol data.” Exact features, redaction, empty
renderer environment and null output must be checked in any experiment.
[Backend selection and logging](https://docs.rs/wayland-backend/latest/wayland_backend/index.html),
[Rust backend implementation](https://docs.rs/wayland-backend/latest/src/wayland_backend/rs/client_impl/mod.rs.html).

`prepare_read`, polling and `flush` support integration with other event sources,
but do not establish a bounded scheduler. `dispatch_pending` dispatches all queued
events and can wait on a frozen queue; `roundtrip` and `blocking_dispatch` are
blocking APIs. A replacement would still need queue/resource limits, controlled
callbacks, fairness and independently driven process cancellation. Retain the
original startup deadline; do not reset it on display connection, configuration
or a readiness notification.
[Event-loop API and limitations](https://docs.rs/wayland-client/latest/wayland_client/struct.EventQueue.html).

Neither `wayland-client`, `wayland-backend` nor `smithay-client-toolkit` is in
the current lockfile or local cached source inventory. No new dependency was
downloaded, compiled, audited, selected or added for these findings. GTK remains
the existing experimental control; a lower-level client is not an accessible,
internationalized, cross-platform UI toolkit by itself.

#### Proposed ownership and failure contract

These are requirements for the next design/implementation review, not new public
types, wire allocations, provider authority or accepted production behavior.

1. **Authorize before transfer.** A trusted installed session/display provider
   must retain the exact connected compositor endpoint and tie it to the same
   session incarnation and revocation lifetime as the attachment. Document its
   trust provisioning and how the compositor is identified. A path, socket
   owner UID, GUI-supplied PID, protocol greeting or caller Boolean is not this
   authority. No currently implemented provider satisfies this contract.
2. **Keep the connection, not its name.** A future owner must transfer only that
   retained connection, without reconnecting after validation. Pin identity and
   lifecycle before and after transfer; refuse ambiguity or replacement. The
   receiver adopts one connected AF_UNIX stream into exclusive owned state.
   Check descriptor type, flags and resource bounds; those checks establish
   shape, not compositor authorization. Account for sender/receiver aliases and
   close them on every rejection, cancellation, partial transfer and process loss.
3. **Version capability delivery explicitly.** The existing
   [GUI entry and receiver](../crates/secure-client-session/src/gui_peer.rs)
   reject surplus inherited descriptors, accept exactly four distinct FIFO
   endpoints, and retire bootstrap after the public reply. The
   [parent attachment](../crates/secure-client-session/src/attachment.rs) sends
   those endpoints once and rejects returned descriptors. Neither passing a
   fifth display fd, substituting a socket for a pipe, appending a selector nor
   using an application command is a compatible extension. A candidate successor
   could carry one explicitly typed display capability in a distinct offer,
   followed by encrypted confirmation bound to that exact offer/attachment.
   Its encoding, role order, maximum ancillary data, credentials, transcript
   binding, mixed-version refusal and one-use state machine must be specified
   and reviewed before implementation. Preserve strict v1 refusal; do not add
   downgrade negotiation or retain bootstrap indefinitely.
4. **Do not confuse transfer with readiness.** Receipt/adoption does not unlock,
   release private views or finish startup. A future encrypted readiness frame
   must belong to the admitted renderer, current attachment and display grant,
   with bounded once-only consumption. The core checks current child, protocol,
   storage, lifecycle and original clock immediately before acceptance. Empty
   marker files and `report_complete` remain test/trusted-embedding observations,
   not a substitute for this protocol. Success never ends supervision.
5. **Retire instead of reconnecting.** Display/provider/parent loss, OS lock,
   suspension, timeout, cancellation or ambiguous cleanup retires the attachment
   and its views. A new compositor/session requires a new authorized attachment
   and any required fresh authentication. Do not silently reopen a path, switch
   to X11, adopt another default display or reuse an old readiness report.

The selected compositor, renderer and operating-system graphics path are trusted
endpoint components: they necessarily handle displayed plaintext/pixels. Wayland
descriptor transfer is not application E2EE and does not encrypt compositor
buffers. This design cannot protect displayed content from a compromised desktop,
screen capture by an authorized participant or physical observation; it does not
claim physical key/data separation. Existing encrypted application IPC remains
mandatory. See the [endpoint boundary](SECURE_CLIENT_ADMISSION_CONTRACT.md#2-process-and-ownership-boundary)
and [threat model](THREAT_MODEL.md).

#### Next bounded work and acceptance

First evaluate the public adopted-stream path in an isolated, nondefault,
dependency-reviewed **connection-only** experiment. It must not change the
secure bootstrap, GTK binding, normal clients or installed launchers. Use only an
owned disposable compositor/socketpair and fixed synthetic content. Pin the
exact dependency closure, licenses, MSRV and backend features before compiling.
Require evidence for the actual supplied connection, no name lookup/fallback,
socket closure on failure, silent/malformed/stalled peer handling and finite
parent-driven cancellation. This experiment cannot admit a display or select a
product toolkit, even if it succeeds.

Only then decide whether an upstream public GTK solution or a separately
evaluated toolkit meets the full UI requirements. Resolve actual display-provider
provenance and the successor delivery contract before joining native dispatch.
The delivery campaign must distinguish missing/extra/wrong-type/duplicated rights,
wrong role or attachment, replayed confirmation, stale provider/session,
substitution before/after adoption, cancellation with buffered rights, surviving
aliases, event floods, compositor death and restart. Test successful observed
readiness without permitting a wrong-window or late report. Run genuine desktop
lock/suspend acceptance separately; a private compositor is not that evidence.

The new native bootstrap regressions cover only connected-stream substitution
and an extra stream descriptor, including descriptor release. They deliberately
keep the existing protocol unchanged.
[Executed scope](TESTING.md#display-handoff-boundary-regressions-2026-09-10).

### Fixed GTK profile surface (2026-09-11)

`GtkProfileSurfaceV1` is a separate nondefault consumer of the real encrypted
`LinuxGuiPeerV1`. It can only list bounded profiles and select one into a locked
state. Its four buttons display ordinals, never opaque references, profile paths,
keys or private content. A terminal profile list is consumed/ACKed immediately;
up to four reference names stay internal until selection or loss. Core validation
and concrete endpoint/native ownership remain authoritative. GTK state cannot
grant native success, select an arbitrary path or unlock anything.

The profile trace accepts only its exact request/kind/view/retirement ordering,
with one unavailable selection invalidation allowed to overtake Accepted on the
independent control lane. It publishes fixed locked status only after reading
Locked and retiring the terminal. Reentrant GTK setters recheck state per control;
display loss synchronously retires the peer before renderer/widget disposal.
There is no new generic automation/API listener, private-view projection, native
permit, supported exact-FD adoption or trusted compositor provider. Existing
normal launchers and diagnostic control behavior stay unchanged.

The separate headless test uses actual GTK widgets, original-deadline typed
startup, and independent private login1 sources. Its empty timing markers neither
carry authority nor add a production ready/detach protocol. Deliberate teardown
pauses attachment polling only after the exercised protocol work is complete;
source-lock instead keeps the actual driver live through revocation. A native
SIGKILL/reap proves fencing, not Rust Drop or private-memory erasure.
[Current profile GUI evidence](TESTING.md#encrypted-gtk-profile-controls-2026-09-11).

### Child-owned locked selection driver (2026-09-11)

The nondefault profile-attachment feature adds
`LinuxClientAttachmentV1::start_with_profile_handoff` and
`NativeLogindGuardV1::drive_owned_profile_attachment`, plus its typed renderer-
startup variant. This explicit mode never extracts or replaces the actual
child/core/protocol/storage. Ordinary diagnostic drivers reject it before
bootstrap; the profile driver likewise rejects ordinary attachments.

The original guard checks child membership before bootstrap and remains owned
throughout profile switches. Each new profile starts its own fixed-system source
and validates this exact child against it before selection succeeds. Both source
revisions/epochs, process lifetime and original deadlines remain checked around
protocol progress. Retiring a monitor stops new refreshes and consumes an existing
reply before native detach; uncertain cleanup cannot silently restore the prior
profile. Cancellation closes the actual attachment before retained native work
is destroyed, including unpolled driver cancellation. Reaping remains owned by
the retained child attachment, not a caller cleanup-success flag.

This is process/protocol ownership evidence, not a rendered or admitted GTK GUI.
No generic display provider, observer or startup report grants private/native
authority. Normal launchers and catalogue availability remain unchanged; unlock,
private views and GUI Detach/`Quiesced` are still unavailable.
[Exact-child tests and remaining work](TESTING.md#supervised-child-profile-selection-2026-09-11).

### Endpoint-owned locked selection coordinator (2026-09-11)

The separate nondefault `NativeCoreProfilesV1` owns an actual encrypted core
protocol/storage/registry attachment. It consumes only internally resolved
`CoreProfileSelectionWorkV1` requests, not callbacks, paths, claimed lifecycle
states or human permissions. The core remains responsible for its original
Accepted/terminal/view/ACK discipline; the endpoint establishes and retains
fixed-system login1 plus the real locked native owner. A weak exact-owner watch
does not create a second selection lease or retain the registry singleton.

Selection invalidates old views/references before transfer. Switching requires
joined old native/source cleanup before reserving the new slot. Busy returns
the same unselected attachment and never restores the old native owner. Work
checks the original BOOTTIME deadline independently across awaits. On cancellation
the running context destroys core/protocol ownership before its installed or
pending native owner. No cleanup-success Boolean or GUI `Quiesced` is issued.

This coordinator is **not yet attached to the owned-child supervisor or GTK
renderer**. The earlier diagnostic child driver remains unchanged. Joining their
exact ownership/source/output lifetimes is next; source or socket observation
alone does not admit a GUI process/compositor. Display and fresh-human admission,
full GUI detach, private dispatch and normal launchers remain unavailable.
[Evidence and limits](TESTING.md#endpoint-owned-profile-selection-2026-09-11).

### Selected-profile source and child ownership (2026-09-10)

The current `NativeProfileLifecycleV1::start_logind_in` returns a facade that
co-owns its native controller and fixed-system login1 guard. No raw guard escapes.
Both spawned futures retain the exact profile binding before first poll, with
inner-future destruction ordered before lease release. The source wrapper keeps
polling its cleanup path even after registry loss. `detach` revokes the source,
aborts the locked owner and joins both on one original five-second deadline;
source failure/timeout/cancellation cannot become a successful cleanup receipt.
Only exclusive retention plus final pinned-registry and time checks permit the
original unselected registry attachment to return.

The combined nondefault profile/attachment features expose
`NativeProfileAttachmentDriverV1`. It exclusively borrows this facade and one
actual owned child attachment, and forwards only this facade's own source to the
existing supervisor. It rechecks the binding before and after polls; error or
Drop destroys the inner driver immediately, closes local protocol/storage and
requests child stop, even when a completed wrapper is retained. The caller must
still confirm exact-child reaping. The typed renderer-startup variant preserves
existing timing inputs; it does not supply display or human authorization.

The inner core is still diagnostic-only: no GUI profile selection, native
command, private view or full `Quiesced` result is enabled. Outer-poll registry
checks are not a private-data output fence. The future GUI coordinator must
resolve exact published references, transfer the existing unique registry owner,
integrate asynchronous native results with the original request/ACK/control
deadlines, and guard private outputs at their actual release points. These
changes do not select GTK, authorize a renderer, change bootstrap framing or
substitute for native desktop acceptance or independent review.
[Executed evidence](TESTING.md#selected-profile-source-and-child-coordination-2026-09-10).

### Selected-profile native lifetime prerequisite (2026-09-10)

The endpoint's nondefault `native-linux-profile-lifecycle-evidence` feature adds
`NativeProfileLifecycleV1`: an actual selected native-registry attachment retained
inside a locked lifecycle task. It exposes only fixed-system login1 startup,
rechecked slot/intent and content-free state, plus bounded consuming detach.
There is no configuration extraction, arbitrary provider, manual public observer,
raw controller, keyring/store opening, worker attachment or native operation API.

The task owns retention before first poll and destroys its inner future before
releasing its lease. Abort, cancelled startup/detach and an undriven LocalSet do
not let a competing attachment acquire the slot before task destruction. Detach
returns the original unselected attachment only after joining the owner, proving
exclusive retention and completing current registry checks within its original
five-second budget. The separately returned login1 guard still owns source/
inhibitor cleanup. This limited result is not a GUI `Quiesced` acknowledgement.
[Implementation and tests](TESTING.md#native-selected-profile-lifetime-2026-09-10).

This does not connect GUI `SelectProfile`/`Detach` to native ownership. That join
must live above the session crate: endpoint already depends on session, so adding
the reverse dependency would form a cycle. Exact issued references, projection
retirement, adapter/worker cleanup, admitted renderer/process ownership and
fresh-human authorization still need a concrete endpoint-owned coordinator.
No caller boolean, syntactic reference or successful registry lookup replaces
those requirements. Native commands and production gates remain unavailable.

### Core-side native profile-list join (2026-09-10)

`LinuxCoreSessionV1::with_profiles` now consumes one actual unselected native
registry attachment. It admits only minimal profile listing plus diagnostics;
the normal constructor/launcher still admits diagnostics only. The retained
registry, fixed slot topology and internally issued names are checked without
exporting configuration paths or native handles. Profile names become published
bookkeeping only when a one-use age-bounded view delivery is queued; they do not
authorize a selected lifecycle owner or native operation.

Readiness waiting is now separate from transport progress so the core checks
the external registry again after waiting. The exact configuration remains
unselected throughout, and core loss drops that local lease. This is not native
lock cleanup or a substitute for the required promotion/restore design.
`ReleaseResource` retirement/dependent-view invalidation and selected-profile
dispatch are not implemented by this first list-only join. No private GTK view,
display authority or fresh-human provider follows from it.
[Implementation and tests](TESTING.md#encrypted-core-profile-listing-2026-09-10).

## 2. Fresh transport material: implemented prerequisite

Before any bootstrap work, the attachment driver now monitors its original
startup deadline, child and lifecycle independently of the pending initial
membership response. The private loop calls `require_unstarted`, never
`poll_once`, every scheduled five milliseconds and on lifecycle notifications.
It permits only initial controller-acknowledgement lag; response consumption
still requires the exact original observation revision and epoch. Original
startup expiry or child/controller/lifecycle loss requests stop while retaining
cleanup ownership, even if a D-Bus call has not returned. This is not membership
success, a new timer or permission to send pre-validation bootstrap. Initial and
later waits now both have cooperative lifetime observation; synchronous work on
the same `LocalSet` can still delay scheduling.
[Initial membership evidence](TESTING.md#initial-membership-startup-fence-2026-09-10).

The newer [owned attachment](../crates/secure-client-session/README.md#opt-in-owned-client-attachment)
consumes one authorized child and creates the core identity locally. The live
child's exact credential-bearing, bounded public reply supplies its peer pins;
caller-supplied TLS material or a separately assembled protocol cannot be
substituted. Bootstrap, TLS/suite startup and diagnostic core creation retain
the original enclosing BOOTTIME deadline. Errors close protocol/storage before
requesting child stop, without relinquishing checked reaping ownership.

This is a candidate core-side implementation, not installed bootstrap trust or
an admitted GUI. The test peer independently implements the candidate public
encoding and creates keys after exec. Real peer/parent provenance, loader,
session/display, alias exclusion and native permissions remain outside it.
No unwrap/replacement API is added to let a supervisor accidentally pair another
child with this protocol. The narrow process-observation seam now supports the
opt-in lifecycle join above; it does not resolve installed GUI admission.
[Attachment verification](TESTING.md#owned-client-attachment-2026-09-10).

The nondefault `tls-material-issuer-evidence` feature in the
[channel crate](../crates/secure-client-channel/README.md#opt-in-fresh-transport-material)
provides `IssuedTlsMaterialV1` and the content-free `TlsIssuerErrorV1`.
`new()` accepts no seed, imported private key, path or permission flag.
`into_parts()` consumes it into core material, GUI material and their shared
16-byte attachment. It is not a serialized bootstrap record or native permit.

Three independent OS-random Ed25519 keys form a fresh root and separate
server/client leaves. The root permits certificate signing with no subordinate
CA; leaves explicitly disallow CA use and carry distinct server/client EKUs.
Only the core has the fixed non-user DNS SAN. The existing TLS verifier still
checks certificates and pins the exact peer leaf; this adds no cipher or custom
verification bypass. rcgen signs/encodes certificates but leaves issuer policy
checking to its caller; these constraints are therefore explicit application
choices, not an inferred rcgen guarantee.
[rcgen certificate API](https://docs.rs/rcgen/latest/rcgen/struct.CertificateParams.html).

Certificates expire 600 seconds after the initial sampled whole second, with
60 seconds of backdating. Issuance compares full-resolution initial/final wall
samples and monotonic elapsed time, refusing an observed five-second overrun
or final sample preceding the initial one. Intervening clock changes are not
observable by this check. Synchronous OS entropy/signing cannot be preempted by
this predicate; perform issuance before active channel/native deadlines.
Expiry rejects handshakes, not already established connections. Authentication
ceremonies have separate clocks and cannot reuse certificate lifetime as consent.

Failures in entropy, key generation, duplicate role keys, zero attachment,
clock conversion, signing or existing 4096-byte material limits return no pair.
The root signing key is not retained in returned material. Application-owned
serialized private-key buffers are zeroized; this does not establish erasure
of backend signing objects, library temporaries, allocator, swap or OS copies.
Random generation is not a proof of uniqueness under a broken entropy source.
Current test evidence and dependency limitations are recorded in
[Testing](TESTING.md#fresh-transport-material-and-launcher-design-2026-09-10).

### Process-local keys and actual child evidence

The additional `LocalTlsIdentityV1::{core,gui}` API generates a local private CA
and role leaf independently in each process. `TlsPublicIdentityV1` contains only
bounded public root/leaf certificates. A consuming `bind_peer` combines the
local private leaf with the supplied public peer pins; the existing TLS verifier
requires no shared CA. This avoids transferring private keys between peers.
It does not authenticate how those public pins reached the caller.

The opt-in [process test](../crates/secure-client-session/tests/process_diagnostics.rs)
now execs its separately built fixture helper, generates the child's key after exec,
and exercises three encrypted diagnostic/view/retirement cycles plus unavailable
unlock. Bootstrap exchanges only public metadata and four pipe descriptions over
an inherited anonymous sequenced-packet socket. It validates kernel per-message
sender credentials, exact records and descriptor ownership, and observes pidfd
termination/direct-child reaping. This public test bootstrap is unencrypted,
not an encrypted application fallback or a standardized production protocol.
See [verification and adversarial cases](TESTING.md#process-local-keys-and-child-diagnostics-2026-09-10).

The test now stages its own Cargo-built fixture helper and executes the retained
sealed bytes, not the mutable source pathname. It does not establish independent
GUI code authorization, loader integrity or graphical-session provenance.
No native profile/permission is obtained. Production bootstrap review remains
required: public-key exchange, same-UID credentials and possession alone cannot
authorize arbitrary peers. Kernel descriptor passing and TLS are existing
mechanisms; the test composition is not independent protocol approval.

### Production bootstrap remains an unresolved boundary

The runtime has no private-key exporter, production bootstrap serializer,
listener, credential file or admitted launcher executable. Public fixture keys must not become
runtime defaults. Future delivery must bind each role exclusively to its
admitted process, erase intermediate owned copies and refuse partial handoff,
unexpected descriptors, deadline expiry, child death or replacement.

The admission contract allows a reviewed private bootstrap, including protected
inherited descriptors. That is not a declaration that ordinary pipes are
encrypted, nor approval to send passwords or application data over them.
Specify the initial trust provisioning and every cross-process credential hop
before adding such a handoff. Preserve the user's encrypted-communications
requirement except for the [explicitly approved PAM-internal hop](#approved-os-local-pam-exception-2026-09-16).
Any other proposed helper or bootstrap exception remains unavailable pending
explicit resolution. Do not hide that gap with a custom
cipher, fixture secret, argv/environment token or automatic plaintext downgrade.

## 3. What the Linux authentication APIs actually establish

Read-only local inventory found Linux-PAM 1.7.2, polkit 127, GCR and libsecret.
This is one development host's installed API evidence, not a supported-platform
guarantee. No authentication attempt, credential read, policy mutation or
installed service was performed. No PAM/polkit/GCR binding is added to Cargo.

| Candidate | Evidence from the native API | Design consequence, not a provider implementation |
| --- | --- | --- |
| polkit `CheckAuthorization` | Authorization may be implicit or retained; interaction allows a challenge | A positive Boolean, cache revocation or previous challenge cannot alone establish our fresh context-bound ceremony. [Authority interface](https://polkit.pages.freedesktop.org/polkit/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html) |
| polkit authentication agent session | Uses a trusted setuid helper and a pipe conversation; completion reflects the helper/authority exchange | Real authentication machinery exists, but its privilege, conversation protection, context and exact policy still require review. [Agent session](https://polkit.pages.freedesktop.org/polkit/PolkitAgentSession.html) |
| Linux-PAM | Authentication method follows the service policy; the conversation can establish/change `PAM_USER` | Review a specific service/module policy and final exact user; generic success cannot attest arbitrary freshness requirements. [PAM authentication manual](https://github.com/linux-pam/linux-pam/blob/v1.7.2/doc/man/pam_authenticate.3.xml) |
| GCR system prompt | Displays modal prompts and provides a secret-exchange facility; opening may wait | Prompt display/completion is not account authentication. Recheck cancellation and target after any wait. [GCR SystemPrompt](https://gnome.pages.gitlab.gnome.org/gcr/gcr-4/class.SystemPrompt.html) |
| Existing Secret Service custody | The repository verifies native key custody and lifecycle | An unlocked collection or successful key retrieval is not a new human ceremony. [Native custody implementation](../crates/secure-endpoint/src/integration_evidence/native_custody.rs) |

The next provider investigation should examine a dedicated, policy-specific
native adapter, with PAM as a candidate, rather than selecting any installed
login service. Define allowed modules/factors, no retained/SSO shortcut for this
operation, final-user equality, account checks, null-token refusal, bounded
attempts and cancellation. Unsupported policy or inability to establish fresh
authentication must refuse. Do not install a PAM service, choose a privileged
helper, add unsafe FFI or claim a trusted password surface as part of this batch.
The deployment and encrypted-conversation requirements above remain open.

Typed process identity deserves an explicit regression: the published
`zbus_polkit` advisory describes a UID variant-type error that allowed PID-reuse
authorization bypass. This dependency is **not in this workspace's lockfile**;
the advisory is evidence for reviewing exact subject types/lifetimes, not a
finding against Wobbegong or a completed dependency audit.
[RUSTSEC-2026-0278](https://rustsec.org/advisories/RUSTSEC-2026-0278.html).

## 4. Binding and consuming a genuine result

The core owns the ceremony's immutable context: admitted user/session incarnation,
core and attachment incarnation, selected profile/custody identity, operation,
immutable target, lifecycle revocation epoch and fresh challenge. Never accept
those authority fields, a password or `authenticated: true` from a GUI/bot/test
API. Prompt text alone is not cryptographic context binding.

Use the existing candidate limits: 120 seconds for the ceremony, 30 seconds from
real completion to one consumption, and 60 seconds for a prepared confirmation
intent. Preserve the earlier applicable deadline. Lock, idle, suspend, source
loss, cancellation, target replacement, profile switch and peer/provider death
revoke the context before further effects. Resume never automatically unlocks.

Consume once in the serialized native admission that also rechecks custody,
ownership, lifecycle, immutable target and history/store compare-and-swap.
After a possibly committed effect, reconcile its original durable operation;
do not retry with a reused ceremony or silently issue a new send/delete/recovery.
Uncertain cleanup or outcome must not become a successful lock or commit reply.
This join is not implemented by the issuer, registry or candidate document.

## 5. Ordered implementation and acceptance

1. **Resolve and implement real child admission/bootstrap.** Fix authorized
   executable provenance, exclusive initial credential delivery, process/session
   identity, descriptor inheritance and child cleanup. Test actual two-process
   encrypted diagnostic exchange, mixed roles/attachments, substituted child,
   partial bootstrap, excess descriptors, expiry and reaping. No native unlock.
2. **Join trusted profile references.** Issue only connection-local references
   from retained trusted slots. Define explicit post-create/promotion/restore
   rebinding before using native methods. Test stale references, cross-profile
   aliases, failed switches and cleanup failure; no GUI-supplied configuration.
3. **Select and implement the reviewed fresh-auth provider.** Resolve policy,
   encrypted ceremony transport, privilege and trusted surface first. Test real
   human success separately from cancellation, implicit/cached authorization,
   changed user, target/epoch mismatch, replacement and timeouts. Synthetic
   permits must stay test-only and must not enable native product commands.
4. **Join the bounded native lifecycle slice.** Creation, explicit reconciliation,
   unlock, lock and detach must preserve original deadlines and native ownership.
   Prove one-use admission, atomic result/reference publication and independent
   invalidation before exposing messaging handlers and decrypted GUI views.
5. **Run Linux desktop and SSH acceptance.** Use disposable authorized profiles
   and the separate test-mode GUI controls. Verify actual renderer clearing,
   lock/suspend/resume, crash/restart and independent communicating clients.
   Headless pipes, offscreen widgets and configured CI are not this evidence.
   Multiple kernels and Android/no-Google, Windows, macOS and iOS follow the
   advisory [platform test plan](PLATFORM_TEST_PLAN.md), not new automatic
   blockers for the initial Linux production scope.

All existing runtime, production, release, workload and crypto-economic gates
retain authority. No listener is exposed, no plaintext prototype is relabeled,
and no new production-enable path is introduced.
