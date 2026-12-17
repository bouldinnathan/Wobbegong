# Secure-client TLS pairing evidence

Status: opt-in transport implementation with local test evidence, not native client
admission or production. The default build exposes only false runtime gates.
`tls-pair-evidence` enables a manually driven Rustls TLS 1.3 pair. No listener,
OS transport or deadline supervisor is provided by that feature alone.
`linux-pipe-owner-evidence` additionally enables the Linux pipe owner below.
`tls-material-issuer-evidence` optionally generates fresh in-memory material.
These features provide no launcher, profile registry, endpoint or GUI.
Existing command and synthetic stdio bytes are unchanged.

## Separate contact-comparison transport

Nondefault `tls-contact-confirmation-pair-v1-evidence` exposes
`ContactConfirmationTlsPairV1::{core,prompt}`. Its fixed ALPNs, server name,
exporter labels, binding domain and role bytes are distinct from password
authentication, GUI v1 and display v2. Each lane binds the same nonzero 16-byte
attempt, 32-byte challenge and 32-byte comparison-context digest. With the issuer
feature, `LocalTlsIdentityV1::{contact_confirmation_core,contact_confirmation_prompt}`
generates fresh local keys and exportable public certificates only.

Nondefault `linux-contact-confirmation-pipe-owner-v1-evidence` adds
`LinuxContactConfirmationPipeOwnerV1::{core,prompt}` over the existing four
checked FIFOs, five-second BOOTTIME pairing bound, independent queues, receive
fences and output retirement. Neither wrapper converts to another public profile.
Cipher, framing, certificate checks and all existing transport bounds are shared.

Caller-supplied matching context is not request provenance, a human comparison
or contact trust. This profile moves opaque bytes; the enclosing trusted process
must retain the original request and deadline, supervise the exact admitted child,
check lifecycle/desktop loss and consume its result once. No endpoint, UI, native
write or production feature is enabled by these additions. See
[executed transport evidence](../../docs/TESTING.md#contact-comparison-prompt-transport-2026-10-11).

## Separate authentication-worker transport

Nondefault `tls-authentication-pair-v1-evidence` exposes
`AuthenticationTlsPairV1::{broker,worker}`. It reuses the bounded pinned mutual
TLS 1.3 engine but has independent authentication-only ALPNs, server name,
exporter labels and broker/worker role bytes. Both streams bind a nonzero
16-byte attempt, 32-byte challenge and 32-byte context digest before releasing
opaque application records. It cannot negotiate or convert to GUI v1/display v2.
With the independent issuer feature, process-local
`LocalTlsIdentityV1::{authentication_broker,authentication_worker}` constructors
provide fresh keys with only public certificates exportable.

Nondefault `linux-authentication-pipe-owner-v1-evidence` adds
`LinuxAuthenticationPipeOwnerV1`, constructing fresh TLS inside the existing
five-second BOOTTIME pairing limit. It shares checked FIFO ownership, independent
bounded queues, absolute input/output ages, callback fences and terminal cleanup,
not a public conversion to the GUI owner. Its reserved slot has no inherent
cancellation semantics; an enclosing protocol must define and check them.

Matching context is not authenticated context provenance, freshness, human
presence or a one-use result. Opaque records can repeat. Executable/bootstrap
admission, the earlier ceremony deadline, lifecycle cancellation, PAM worker and
trusted prompt composition, operation-bound result consumption and broker rate
limiting remain separate joins. No endpoint/GUI feature enables this profile,
no credential or production authority is added, and compromised OS/desktop
processes remain outside its protection. See the
[candidate profile](../../docs/SECURE_CLIENT_LAUNCHER_DESIGN.md#authentication-worker-transport-2026-09-16)
and [test scope](../../docs/TESTING.md#authentication-worker-transport-2026-09-16).

## Irreversible local output retirement

The optional v1 Linux pipe owner now offers `begin_output_retirement`,
`check_output_retirement` and `poll_output_retirement`. Entry requires the normal
live paired transport checks, then permanently disables ordinary queue, input,
poll and wait APIs. Only records already queued may be encrypted/written.
Private TLS output helpers neither process buffered inbound packets nor advance
application framing. Each poll writes at most one 4096-byte chunk per lane.

In this sealed mode, full kernel writes retire their exact queued record in
that same turn; ordinary transport scheduling remains unchanged. Input
EOF after sealing does not invalidate local drainage, but a failed pending write
still closes the owner; partial writes/backpressure never count as completion.
Original queue, retained-input and wire deadlines remain, with a fixed additional
five-second maximum for this mode. A retained post-write fence still checks the
earlier deadline after final queue/wire bookkeeping removes its fields.
An enclosing terminal protocol must preserve
its earlier deadline and source/child checks. Pipe ends remain owned until close
or drop so a peer may consume the final output before leaving.

This is local buffering/ownership behavior, not peer receipt, native cleanup,
process exit, erasure, or permission to stop supervision. The display-v2 public
owner does not expose this retirement mode. No TLS profile or wire bytes change.
[Execution scope](../../docs/TESTING.md#detach-output-retirement-2026-09-12).

## Separate display-v2 transport

Nondefault `tls-display-pair-v2-evidence` exposes `DisplayTlsPairV2::{core,gui}`.
It uses the same pinned mutual TLS policy and bounded two-lane engine as v1,
but selects only the fixed display-v2 ALPNs and exporter profile in the
[candidate display handoff](../../docs/SECURE_CLIENT_DISPLAY_HANDOFF_V2.md#separate-successor-transport-profile).
Its constructors consume existing process-local peer material, a nonzero 16-byte
attachment, nonzero 32-byte grant, and caller-computed 32-byte transcript digest.
Both authenticated lanes must agree on all context bytes and the derived exporter
binding before any application record can be queued or released. V1 and v2
profiles cannot pair, even with the same certificates and attachment.

The public type has no v1 conversion, extraction, configurable ALPN or OS-owner
constructor. Existing `TlsLaneV1`, error, queue-result and opaque decrypted-record
types are shared transport values, not version negotiation. V1 constructors,
ALPN, 97-byte binding, framing and default feature choices remain unchanged.
The v2 first binding is a separate fixed **161-byte** binary record, not a new
v1 CBOR field. Existing per-lane I/O, handshake, application and buffering limits
apply; application bodies remain opaque and may repeat.

The transport authenticates possession of the configured TLS keys, not the
provenance of caller-supplied context or certificates. It cannot tell whether
the supplied digest was actually computed from sent Offer/Reply bytes; matching
invented or all-zero digests can pair. It neither issues a display grant nor
parses/accepts Ready. There is no v2 descriptor delivery, admitted provider, GUI
adoption, original-deadline supervisor, once-only Ready state or application
dispatch. Those require the separately reviewed live owner, not a caller flag
or public conversion through `LinuxPipeOwnerV1`. All runtime gates remain false.
[Executed verification](../../docs/TESTING.md#display-v2-tls-successor-2026-09-12).

### Separate Linux display-v2 pipe owner

Nondefault `linux-display-pipe-owner-v2-evidence` adds
`LinuxDisplayPipeOwnerV2::{core,gui}`. It consumes four checked FIFO endpoints
through the existing `LinuxPipeDescriptorsV1` value type and constructs fresh
display-v2 TLS inside a fixed five-second BOOTTIME pairing budget. There is no
public preconstructed-pair import, owner conversion, configurable profile or
deadline reset. Private engine sharing preserves the fixed v2 ALPN/exporter
binding; it does not translate v2 traffic into v1.

The existing driven pipe lifetime supplies control-before-data I/O, three
ordinary plus one reserved control slots, one data slot, retained-input/output/
queued-record deadlines, absolute timer polling and fatal all-endpoint cleanup.
Public methods mirror the v1 owner, including borrowed callback receive fences
and a readiness-only wakeup wait. The original FIFO/flag/identity checks,
SIGPIPE prerequisite, thread-bound ownership, zeroizing component buffers and
cooperative (not preemptive) checks are unchanged. Shared V1-named descriptor,
lane, record, error and read-fence types convey transport values only.

This is real pipe I/O, not five-right bootstrap delivery or a display owner. Its
pairing deadline begins at transport construction, not the earlier child/bootstrap
start. The future enclosing owner must retain its **original** startup deadline
and validate it and live prerequisites before/after active calls. The wait-only
method neither consumes a borrowed outer timer nor decides what its readiness
means; after it returns, the outer owner must check itself before progressing.
Identical opaque Ready-shaped records can arrive twice: no Ready parser or
one-use acceptance is present. Exact sent-record provenance, provider/toolkit
admission, display adoption and continued child/session supervision remain open.
[Executed pipe-owner verification](../../docs/TESTING.md#display-v2-linux-pipe-owner-2026-09-12).

## Pair and application boundary

Control and data require **different independently driven ordered byte streams**.
TLS 1.3 authenticates both certificate peers with the supplied private trust
root; each connection additionally pins the exact expected leaf certificate.
No system root store or dangerous/custom verifier is used. The fixed test-domain
server name is checked; SNI is disabled. Core and GUI configuration constructors
declare a role, not authority to become that role. A reviewed broker must still
bind exact process lifetime, user, graphical session, executable, role and fresh
attachment before this can be used for native admission.

The profile fixes TLS 1.3, AES-256-GCM/SHA-384 and X25519 using the locked Ring
provider. Client and server certificates remain standard WebPKI-verified.
Distinct private-use ALPN identifiers select control versus data. Resumption,
tickets, early/half-RTT application data, key logging, secret extraction and
certificate compression are disabled. No plaintext application fallback exists.
TLS ClientHello/ServerHello remain standard handshake metadata, not an anonymity
or all-metadata encryption claim. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html).

Both TLS handshakes must complete and satisfy their pins before pairing. Export
32 bytes from the data connection using label `EXPORTER-Wobbegong-client-data-v1`
and the 16-byte attachment as context. Export 32 bytes from the control connection
using label `EXPORTER-Wobbegong-client-pair-v1` and context
`data-exporter[32] || attachment[16] || sender-role[1]` (core=1, GUI=2).
Only the final binding is sent, encrypted, on **both** streams. Exporter material
and bindings are private, never diagnostics or capabilities for another service.
This is a candidate composition of the standard TLS exporter, not an independent
protocol-security approval. [TLS exporters, section 7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5).

The first decrypted record on each lane is exact canonical CBOR:

| Integer key | Required value |
| --- | --- |
| 0 | Byte string `org.wobbegong.secure-client.tls-pair` |
| 1 | Unsigned version 1 |
| 2 | Nonzero 16-byte attachment |
| 3 | Sender role, core=1 or GUI=2 |
| 4 | 32-byte pair exporter binding |

The entire record must equal the locally derived expected canonical bytes in
constant time; no generic CBOR decoder or normalization is used. This disjoint
transport-evidence domain allocates no command, response, control or secure-v1
opcode. A four-byte big-endian nonzero length precedes each record **inside TLS**.
It also frames subsequent opaque application records. Outer bytes are standard
TLS records, never a plaintext length-prefixed application side channel.

Application queueing/release is refused until both peer bindings verify. Swapped
lanes, mismatched attachments/roles/pins, replayed or foreign TLS records and
mixed fresh sessions must fail closed. Any fatal failure or explicit `close`
drops both lanes; recreating one side of an old attachment is not supported.
Pairing proves possession of the configured credentials and both TLS sessions,
not genuine process identity, fresh human authentication or permission to unlock.

## Ownership, bounds and driving

- Each feed/drain handles at most 4096 ciphertext bytes. Keep unconsumed input
  and partial output in bounded lane-local buffers. Drain/write each byte once,
  in order; never drop, replay, retarget or share one ordered stream across lanes.
- Handshake and pairing have a 32 KiB input and output budget **per lane/direction**.
  Certificate, peer-root and PKCS#8 inputs are separately capped at 4096 bytes.
- Control application bodies are 1–1024 bytes; data bodies are 1–65536 bytes.
  One complete decrypted record is retained per lane. Its presence backpressures
  that lane's input, not the other lane. There is no unbounded application queue.
- Pending TLS output backpressures subsequent application queueing on that lane.
  Configured Rustls application-output limits are 8192 bytes for control and
  131072 for data. Only one application frame is admitted into empty output,
  leaving ample room for its TLS overhead. These settings are not exact caps on
  every Rustls control/handshake allocation; Rustls applies the write limit before
  adding record overhead. Handshake wire limits are separately enforced.
- The TLS engine alone is **not** the four-slot resource/control reserve, a priority scheduler,
  an attachment/global byte accountant, or an absolute-deadline/wakeup owner.
  The optional pipe owner below supplies bounded transport queues and deadlines;
  semantic invalidation capacity and application-wide accounting remain separate.
- A record returned by `take_application` is decrypted opaque data, not a parsed
  command, authorized view, commit, delivery, recipient ACK or cleanup proof.
  Join the separate decoder, resource registry, native authorization, view age
  and renderer clearing before using real content. No endpoint dependency exists.

Owned input key copies, application frames, read scratch and exporter bindings
use zeroizing buffers. Rustls and the OS retain their own allocations/copies;
this component does not prove their erasure or impose a global allocator/CPU
bound. Rustls `set_buffer_limit` governs application writes, not every internal
handshake allocation. [Rustls buffering](https://docs.rs/rustls/0.23.45/rustls/struct.ConnectionCommon.html#method.set_buffer_limit).
The current unbuffered implementation also has an internal plaintext `Vec`;
we do not equate that API's name with a verified no-copy/erasure guarantee.
No logs, key-log path, raw TLS errors, content, IDs or credentials are exposed
through this crate's diagnostics. A caller still owns and must clear its copies.

## Opt-in fresh transport material

`tls-material-issuer-evidence` exposes `IssuedTlsMaterialV1::new()` and its
consuming `into_parts()` result: core material, GUI material, shared attachment.
It generates three independent OS-random Ed25519 keys for a fresh per-pair CA
and separate server/client leaves. The exact existing mutual certificate/pin
verification and TLS profile remain in force. No caller seed, imported-key
fallback, raw key accessor, credential file or listener is provided.
`SECURE_CLIENT_ISSUER_RUNTIME_ENABLED` remains false and default builds omit
the API. Possessing fresh material is not process admission or human permission.

The certificates use fixed non-user labels, exclusive role EKUs and a core-only
DNS SAN. Their validity ends 600 seconds after the initial sampled whole second,
with 60 seconds of backdating. Issuance refuses observed five-second elapsed
overruns and a final wall-clock sample earlier than its initial full-resolution
sample. This cannot detect intervening clock changes or interrupt a blocked OS
call. Certificate expiry is a handshake check, not established-session revocation.
Generate before active channel/native deadlines, not during native work.

Zero/failed attachment entropy, key failures/collisions, clock or certificate
errors and existing material-size bounds refuse without a partial pair. The CA
signing key is not retained. Application-owned serialized key copies use
zeroizing guards; backend objects and OS/allocator copies are not proven erased.
The issuer owns explicit CA and key-usage policy; rcgen's signing API is not a
policy validator. [rcgen API](https://docs.rs/rcgen/latest/rcgen/struct.CertificateParams.html).

The feature pins rcgen 0.14.10 (`ring`, `zeroize`) and time 0.3.55 (`std`), with
defaults off; getrandom 0.4.3 and the Ring/TLS provider were already locked.
No PEM or optional X.509 parser is enabled. The new dependencies are evidence-only,
not a completed independent dependency/cryptographic review. See
[executed tests and dependency scope](../../docs/TESTING.md#fresh-transport-material-and-launcher-design-2026-09-10)
and the [candidate launcher/provider design](../../docs/SECURE_CLIENT_LAUNCHER_DESIGN.md).
Actual child provenance and exclusive bootstrap delivery remain unimplemented;
this API is not a bootstrap wire record or permission for plaintext credential hops.

### Process-local private identities

The same issuer feature additionally exposes `LocalTlsIdentityV1::{core,gui}`.
Generate it inside the intended process: it creates an independent local CA and
role leaf, drops the CA signing key, and retains only that process's private leaf
key. `public_identity()` borrows a `TlsPublicIdentityV1` with public `root_der()`
and `leaf_der()` accessors. There is no private-key exporter, imported-key or
deterministic-seed constructor. Existing certificate time/size/role policy and
backend-erasure limitations apply.

`TlsPublicIdentityV1::new(root, leaf)` copies distinct nonempty public certificate
inputs, each at most 4096 bytes. This is shape validation, not X.509 verification
or process admission. `bind_peer(peer)` consumes both the local identity and
supplied public record to construct ordinary `TlsPeerMaterialV1`. The peers can
use different private CAs; each trusts and pins the supplied opposite public
certificates. Mutual TLS still checks signatures, roles and possession, then
the existing attachment/exporter exchange pairs both lanes.

Fifteen focused tests include reciprocal independent-CA TLS, public-boundary
and issuance faults. The separate session crate now exercises this API in an
actual exec'd child without transferring private keys. Its public-only bootstrap
is **test scaffolding**, not trusted executable/graphical-session admission or
a production provisioning protocol. See [process evidence and limitations](../../docs/TESTING.md#process-local-keys-and-child-diagnostics-2026-09-10).

## Opt-in Linux pipe owner

`LinuxPipeDescriptorsV1::new` consumes four distinct input/output pipe ends.
It checks FIFO type, access direction, `NONBLOCK`, `CLOEXEC`, absence of `ASYNC`
and distinct kernel pipe identities. It neither opens a caller-selected path nor
duplicates descriptors or changes their flags. FIFO shape does not distinguish a
named FIFO from an anonymous pipe. A future trusted broker must supply the right
exclusive open-file descriptions and authentic peers; validation cannot prove
absence of aliases or prevent hostile same-process flag changes.

`LinuxPipeOwnerV1::{core,gui}` adopts those descriptors, the TLS pair, bounded
lane-local buffers and a kernel timer. The owner is non-cloneable and cannot be
sent/shared across threads. All stateful public operations check deadlines and
fatal pipe readiness before and after work. EOF/HUP, broken output, TLS failure,
observed descriptor/clock loss or expiry closes the whole pair, dropping its
descriptors, timer and retained buffers. Buffered content is withheld on observed
loss; returned records and library/kernel copies remain outside its erasure scope.

- Pairing has one absolute five-second budget from construction, including
  flushing both local binding records. Queue admission starts an immutable
  five-second outgoing-record deadline; backpressure does not renew it.
- Retained input has a conservative five-second epoch from first observed read.
  Partial outer TLS headers/bodies, application prefixes/bodies, hidden Rustls
  plaintext and held complete records keep that epoch alive. Taking one record
  cannot give an already buffered second record a fresh allowance. A continuously
  nonempty receive epoch therefore can expire even if individual records progress.
- Pending wire output retains its own five-second deadline until completely
  drained. Queue slots include the currently writing record until its ciphertext
  has left owned buffers; kernel acceptance is not recipient delivery.
- Control has three ordinary slots plus one separate reserved opaque slot, in
  FIFO order. Data has one independent slot. Ordinary overflow returns bounded
  backpressure. A second occupied reserved slot closes: this transport cannot
  safely guess semantic invalidation coalescing. Each control/data body is still
  bounded to 1024/65536 bytes. These slots do **not** implement response/control
  schemas, exact global application-byte accounting, native invalidation or ACKs.
- `poll_once` performs bounded nonblocking work, control before data. `wait_once`
  waits at most one second on independent readiness and an absolute `BOOTTIME`
  timer, then must be driven again. There is no background thread. The original
  deadline survives polls, partial progress and timer rearming.

The later protocol-composition batch adds `with_application`: the callback
borrows bytes plus a nontransferable `ApplicationReadFenceV1` and must recheck
after parsing, before use. The original receive epoch remains live through the
callback; ignored guard failure, callback refusal or unwinding closes the pair.
Returned callback values are dropped on late refusal, not guaranteed erased;
caller-made copies/effects cannot be retracted. The older `take_application`
still explicitly transfers bytes outside this owner's retention/erasure scope.

`is_output_idle` reports local queued/ciphertext buffering, never peer receipt.
`wait_once_with_wakeup` borrows one extra readiness descriptor without reading,
duplicating or modifying it. It can shorten the poll but never renew a transport
deadline; its owner must interpret and recheck the wake cause. These seams support
the separate [protocol owner](../secure-client-session/README.md), not native
authorization or complete semantic resource ownership.

`wait_for_activity_with_wakeup` is the separate **wait-only** composition seam.
It performs readiness/deadline checks without application or TLS record progress,
leaving queued bodies, deadlines and wakeup bytes untouched. The outer core can
therefore revalidate its native profile registry after waiting, before calling
`poll_once`. It neither grants authority nor accepts an authorization callback.
Its native regressions hold queued data across the wait, then require explicit
progress for delivery; lost wakeup and original-deadline expiry close the owner.
Immutable TLS observation also leaves genuine pending bindings and buffered
partial/complete application framing unchanged. Normal active-call wrappers
still validate buffered framing before application callbacks; an encrypted
malformed-trailing-frame regression preserves that refusal ordering.
The older `wait_once`/`wait_once_with_wakeup` still include transport progress and
must not be used where an outer prerequisite must be rechecked after the wait.

The fallible clock pins the current time namespace and refuses observed namespace,
process, clock or monotonicity loss. Absolute BOOTTIME includes suspend elapsed
time, but this timer does not wake the OS. The event-loop owner must drive cleanup
before further use after scheduling/resume. This is not preemptive erasure,
native suspend acceptance, a timestamp for unread kernel bytes, or proof that a
syscall cannot race expiry after its preceding check.
[Linux timerfd semantics](https://man7.org/linux/man-pages/man2/timerfd_settime.2.html).

The host must keep `SIGPIPE` ignored for the owner's lifetime: unlike sockets,
pipes have no per-write `MSG_NOSIGNAL`. Construction and each write check a bounded
fixed procfs status record, requiring the ignored-signal bit without logging or
retaining process fields. The owner never changes process-wide signal policy.
Trusted procfs/mount state and stable host signal policy remain prerequisites;
observations cannot defeat a hostile in-process race.
[Linux pipe behavior](https://man7.org/linux/man-pages/man7/pipe.7.html),
[procfs signal masks](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html).

## Evidence and remaining work

Public deterministic certificate/key fixtures exist only in the unit-test
binary; they cannot be a production broker or authentication permit. Local tests
exercise genuine mutual TLS, pin/role/attachment/lane/session rejection, record
tampering and replay, frame limits, backpressure and fixed diagnostics. Two
Linux tests use four real nonblocking anonymous pipes, including the handshake.
One deliberately fills the core's data pipe until an OS write returns
`WouldBlock`, delivers encrypted control from that same core while a fresh data
write is still blocked, then drains and decrypts the retained maximum-size data
record. Canary absence is corroborating evidence, not a cryptographic proof.
These are two endpoints in one test process, not a native GUI or process-admission
test. See the [dated verification record](../../docs/TESTING.md#secure-client-tls-pair-2026-09-10).
The component is not joined to a GUI, native keyring, SSH host, release or
production gate.

The subsequent [Linux owner verification](../../docs/TESTING.md#secure-client-linux-pipe-owner-2026-09-10)
reports 67 combined tests: 31 TLS tests plus 36 owner/clock tests. Nine actual
owner I/O tests include same-sender reserved control under freshly witnessed
data `EAGAIN`, recovery, disconnect/drop, ordinary five-second expiry and a
shortened timer wakeup before the one-second fallback. Private shortened
trickle/clock cuts are distinguished from real suspend/native admission.

```sh
cargo test --locked --offline -p wobbegong-secure-client-channel
cargo test --locked --offline -p wobbegong-secure-client-channel --features tls-pair-evidence
cargo clippy --locked --offline -p wobbegong-secure-client-channel --all-targets --features tls-pair-evidence -- -D warnings
cargo test --locked --offline -p wobbegong-secure-client-channel --features linux-pipe-owner-evidence
cargo clippy --locked --offline -p wobbegong-secure-client-channel --all-targets --features linux-pipe-owner-evidence -- -D warnings
cargo test --locked --offline -p wobbegong-secure-client-channel --features tls-material-issuer-evidence,linux-pipe-owner-evidence -- --test-threads=4
```

Rustls is now pinned to 0.23.45 to address
[RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285.html).
The upstream fix rejects handshake messages that improperly cross an encryption
level change within one record. The existing `std`/`ring` feature selection and
TLS suite remain unchanged. The 2026-10-11 advisory audit also found two issues
in the separately locked optional `libcrux-kem` group-provider graph; this TLS
update does not resolve those findings or certify production readiness.
Independent protocol review, broker/credential lifecycle, actual process binding,
native deadline/cancellation integration, memory evidence, resource/response codecs and
native GUI/desktop integration remain open. Physical key/data separation is
not established. Production, release and contributor/compute gates stay closed.
