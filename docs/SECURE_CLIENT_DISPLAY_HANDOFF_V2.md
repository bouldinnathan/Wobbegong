# Candidate secure-client display handoff v2

## Selection status (2026-09-12)

This exact-FD design is **deferred and optional**, not a prerequisite for the
first Linux release. The user selected
[standard GTK with an explicitly trusted logged-in desktop](SECURE_CLIENT_LAUNCHER_DESIGN.md#selected-first-release-display-model-2026-09-12).
That route uses a separate one-selector launch/entry profile and unchanged v1
four-FIFO encrypted application IPC. It does not implement or weaken the v2
records below, claim an attested compositor, or turn fixture readiness into
authority. The empty-environment/five-right requirements below apply only to
this deferred exact-FD candidate, not the selected trusted-desktop profile.
Fresh-human authorization, private-output fencing and closed production gates
remain required independently of display strategy.

Status: **candidate, not an admitted protocol or production implementation**,
2026-09-12. The nondefault contract `display-bootstrap-v2-evidence` feature implements
only the bounded, untrusted byte grammar below. It has no allocator, OS access,
crypto, descriptor transport, GUI constructor or authority issuer. No production
application runtime consumes these records. The existing v1 bootstrap and all
gates are unchanged. Separate session helpers compute/check byte bindings; a
separate opt-in exchange owner now observes encrypted once-only Ready claims
under its own fixed clock. Neither is capability delivery or readiness acceptance.

This separates three obligations: independent compositor authorization, delivery
of its exact retained connection, and the admitted renderer's live readiness.
The [native GTK experiment](../testing/gtk_inherited_display/README.md) proves
conditional adoption and a fallback counterexample; it supplies none of that
authorization. A supported lifetime-safe no-fallback GTK constructor and trusted
installed display provider remain unresolved for this deferred candidate. Do
not claim this exact-FD contract is satisfied by private FFI, an environment
selector, a same-UID assertion or another connection-only probe.

## Exact candidate records

All integers below are unsigned big-endian. Concatenation is literal; there is
no alignment, optional extension, alternate ordering or trailing data. Attachment
is 16 nonzero-as-a-whole bytes and grant is 32 nonzero-as-a-whole bytes. A future
core must generate both freshly using the OS cryptographic random source and retain
their association with the exact
child/session/provider, not accept renderer-selected values. Syntax checking
does not generate, issue or authenticate either value.

`certs` is `u16(root_length) || root_bytes || u16(leaf_length) || leaf_bytes`.
Each certificate occupies 1–4096 bytes. These are public certificate-shaped byte
strings, not ASN.1 validation, trusted chains, or private TLS keys. The existing
process-local TLS identity design remains required. No credential or private
state path is added to a public packet.

| Record | Exact bytes after its domain | Required future transport |
| --- | --- | --- |
| Offer | `0x01 || attachment[16] || grant[32] || 01 02 03 04 05 || certs` | One owned-parent credentialed SEQPACKET, exactly five rights |
| Reply | `0x02 || attachment[16] || grant[32] || offer_sha256[32] || certs` | Same exact bootstrap, child credentials, no rights |
| Ready | `0x01 || attachment[16] || grant[32] || transcript_sha256[32]` | A separately admitted successor encrypted control suite, never public bootstrap or current v1 control grammar |

Offer/reply domain: ASCII `org.wobbegong.client.display-bootstrap.v2`.
Ready domain: ASCII `org.wobbegong.client.display-ready.v2`.
The exact domains include no terminating NUL. All maxima derive from these
fixed layouts: Offer at most **8,291 bytes**, Reply at most **8,318 bytes**, and
Ready exactly **118 bytes**. The codec rejects oversized input before parsing certificate
lengths. Ready is fixed-size, carries only one mapped-state selector, and never
contains a PID, path, timestamp, native pointer, screenshot or caller permission.
A hash containing zero bytes, including all-zero bytes, is legal syntax: it must
later be compared with the actually computed hash, not treated as authority.

Descriptor role tags are **receiver-relative**, fixed and not negotiated:

1. GUI control input: read-only FIFO.
2. GUI control output: write-only FIFO.
3. GUI data input: read-only FIFO.
4. GUI data output: write-only FIFO.
5. One already-connected AF_UNIX SOCK_STREAM display endpoint.

Roles 1–4 retain the existing distinct FIFO/NONBLOCK/CLOEXEC/no-ASYNC rules;
role 5 is not a pipe and must never pass through that pipe constructor. The
future receiver needs `MSG_CMSG_CLOEXEC`, exactly one credentials record and one
rights record, fixed ancillary capacity for five rights plus one credential,
and refusal of truncation, duplicates, missing/excess/unknown control messages.
Its ancillary owner must close every delivered right on rejection, including
ones beyond the intended count. Kernel numeric descriptors are not wire fields.

The receiver must retain and compare the actual delivered socket identity before
and after supported toolkit adoption, without reading, duplicating, closing or
dispatching a toolkit-borrowed descriptor. Validate stream/domain/connectedness,
flags and independently supplied provider binding; those shape checks alone do
not authorize the compositor. A blocking-mode transition, if required by the
selected public toolkit contract, affects the shared open-file description and
must occur only after sender aliases have been retired. No current adapter is
approved by this paragraph.

## Binding and state ownership

Candidate `offer_sha256` is SHA-256 of the **complete exact offer bytes**, including
the domain, role tags and both public certificates. Candidate transcript is:

```text
SHA256(
  ASCII("org.wobbegong.client.display-transcript.v2") ||
  u32(offer_length) || complete_offer ||
  u32(reply_length) || complete_reply
)
```

There is no terminating NUL. Hashes bind recorded bytes, **not** SCM_RIGHTS
objects or provider authority. The future core must associate the fresh grant
with the exact capability it actually sent, and the trusted receiver must check
its actual adoption. The dependency-free contract codec deliberately does not
compute or verify these hashes. Do not accept its parsed digest as a comparison
result. The separate helper below recomputes them; it still cannot authenticate
a sender or bind a descriptor to the bytes.

### Implemented byte-binding checks

The session crate's nondefault `linux-display-transcript-v2-evidence` feature
implements the exact existing hash construction in
[`display_transcript.rs`](../crates/secure-client-session/src/display_transcript.rs).
`hash_display_offer_v2` requires a valid Offer and hashes every original byte.
`hash_display_transcript_v2` requires a valid Offer and Reply, compares their
attachment/grant and the recomputed Offer hash, then hashes the specified domain
and `u32` big-endian lengths with the unmodified records.
`verify_display_ready_bytes_v2` also checks the Ready kind, exact size, attachment,
grant and recomputed transcript hash. Invalid or oversized input is rejected by
the bounded codec before hashing; no record is reencoded or allocated.

This is a stateless relation between caller-supplied public bootstrap bytes and
a supplied Ready claim. Consistent fabricated records can match, including
opaque non-certificate bytes; repeated identical calls intentionally succeed.
No capability is received or retained, no provider or sender is authorized, and
no peer/TLS state, clock, freshness or one-use state is checked. The helper is
not an acceptor and is not wired to the application or the current v1 suite.
A future reviewed owner must join these checks to actual transmitted records,
authenticated successor transport, exact rights/provider/child ownership and
the original deadline. [Executed verification](TESTING.md#candidate-display-transcript-bindings-2026-09-12).

### Separate successor transport profile

The isolated transport component implements an explicitly selected `DisplayTlsPairV2` under
channel feature `tls-display-pair-v2-evidence`, not a new mode of a public v1
constructor. Its fixed lane ALPNs are `wobbegong-client-display-control-evidence/2`
and `wobbegong-client-display-data-evidence/2`. Each connection advertises only
its exact identifier; there is no v1 fallback or generic ALPN input. This uses
the existing mutual-certificate, exact-leaf-pin, TLS 1.3/AES-256-GCM-SHA384/X25519
policy and all existing transport bounds. No resumption, early data, key logging,
certificate compression or alternate trust verifier is introduced.

The primary transport design keeps the provider/delivery/owner obligations above
unresolved: the channel receives caller-supplied public context, not a display
capability. Define `C = attachment[16] || grant[32] || transcript_sha256[32]`.
Both nonzero identifiers must be supplied by the later retained owner; the
channel neither generates them nor computes/verifies the supplied transcript.
After both pinned full TLS handshakes complete, derive 32 bytes from the data
connection using label `EXPORTER-Wobbegong-client-display-data-v2` and context
`C`. Derive 32 bytes from the control connection using label
`EXPORTER-Wobbegong-client-display-pair-v2` and context
`data_exporter[32] || C || sender_role[1]`, where core=1 and GUI=2.
Only the final binding goes on the wire, encrypted on both lanes. The first
decrypted record on each lane must equal these exact locally derived bytes:

```text
ASCII("org.wobbegong.secure-client.display-tls-pair.v2") ||
0x01 || attachment[16] || grant[32] || transcript_sha256[32] ||
sender_role[1] || pair_exporter[32]
```

The record is exactly **161 bytes**. There is no terminating NUL, CBOR
normalization or optional field. The existing
four-byte big-endian inner TLS record length and constant-time complete binding
comparison remain. This is a candidate application composition of
[TLS exporters](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5) and
[ALPN selection](https://www.rfc-editor.org/rfc/rfc7301.html#section-3.2), not a new
primitive or independent protocol-security approval.

The distinct type reuses existing lane/error/opaque-record value types, but
exposes no v1 conversion or pipe-owner extraction. Supplying matching forged
context still cannot authorize a provider or prove that its bytes were actually
sent. A later owner must pin the exact public certificates in the actual Offer/
Reply, recompute their transcript and join it to this context. This transport
does not parse Ready, enforce its one-use state, own descriptors or keep the
original startup deadline. It releases only opaque records after both bindings
match. The application grammar and live readiness acceptor remain separate work.
Delivery still awaits the joint provider/toolkit/ancillary/lifetime review below;
this isolated transport step does not approve capability delivery.
[Executed transport verification](TESTING.md#display-v2-tls-successor-2026-09-12).

### Separate Linux pipe transport owner

The channel's nondefault `linux-display-pipe-owner-v2-evidence` feature now
provides `LinuxDisplayPipeOwnerV2`. Its explicit core/GUI constructors consume
four checked FIFO ends and create fresh display-v2 TLS under the existing
transport-local five-second BOOTTIME pairing deadline. It privately shares the
driven owner engine, retaining v2 ALPN and binding state without public extraction,
conversion, negotiation or already-paired import. Existing queue, retained-byte,
record-age, descriptor/clock and callback-failure cleanup rules remain unchanged.
No fifth display descriptor is consumed, sent or authenticated by this component.

This deadline starts before fresh TLS construction, **not** before prior child,
public bootstrap or toolkit work. It cannot substitute for the original parent
startup budget below. A supplementary borrowed timer is only a readiness input;
the wait-only method leaves it and transport queues untouched so the enclosing
owner can recheck itself before active work. Actual-pipe tests demonstrate that
an expired supplementary timer is not automatically an authorization or refusal
decision here. The caller must interpret it and close on its own expiry.
Application records remain opaque and repeatable; no Ready acceptor, provider
authority, actual Offer/Reply association or original-parent lifetime join is
implemented. This is an additional live-I/O prerequisite, not approval of the
five-right delivery or production handoff.
[Executed verification](TESTING.md#display-v2-linux-pipe-owner-2026-09-12).

### Separate certificate and claim exchange owner

The session's nondefault `linux-display-exchange-v2-evidence` feature adds
`LinuxDisplayExchangeV2` without changing the v1 parent or GUI owner. It captures
one fixed five-second BOOTTIME budget before local key generation. Only copied
public certificates are exposed during preparation; there is no imported local
key or caller-selected role change. Binding consumes four FIFO endpoints and
requires the exact local root AND leaf in the correct Offer/Reply record.
Opposite-record certificates become TLS peer pins. The transcript is computed
from validated exact records, never accepted as a caller-supplied digest.

It retains zeroizing copies of those records and the exact expected Ready bytes.
After both v2 TLS lanes pair, the GUI can locally queue one exact Ready CLAIM on
reserved control. Core claim observation checks the retained transcript under
both receive-age and original-exchange-clock fences. Malformed/mismatched claims,
wrong-role control, all application data, and repeated claims are fatal. A second
already-buffered claim is checked before returning `ClaimObserved`; a later
arrival is rejected on a later drive. Progress is retained status, not a new
receipt on each poll, and no claim grants display authority.

The clock persists through binding, pairing, waits and valid claim observation;
the claim never completes or resets it. Wait-only transport readiness is followed
by an original-clock check before active work. This is cooperative fencing, not
preemption inside syscalls/cryptography or background expiry. Failure/unwind,
close/drop retires this owner's keys, record copies, FIFOs and timer. It owns no
child, display, provider or caller-retained copies and claims no such cleanup.

The implementation deliberately has no finish, pipe/clock extraction, Ready-as-
admission token or command dispatch. Caller-supplied records can be consistent
but never sent; no fifth right or bootstrap packet is transferred here. This
clock is not automatically the **earlier parent attachment clock**. Actual
sent-byte/child/provider association, alias retirement, original parent budget
and live display/core/storage/session supervision remain requirements for the
concrete owner below, after the joint review prerequisite. This isolated claim
component does not satisfy or bypass that prerequisite.
[Executed scope](TESTING.md#display-exchange-claim-owner-2026-09-12).

### Required future live owner

The planned owner sequence is:

```text
Authorized provider + exact owned child + original startup deadline
  → send one Offer and five rights → retire sender aliases
  → consume exact Reply, matching attachment/grant/computed offer hash
  → retire public bootstrap → pinned TLS and explicit successor suite
  → adopt exact display; map own window while parent supervision continues
  → consume encrypted Ready with computed transcript binding
  → recheck child/core/storage/provider/session/deadline → keep supervising
```

This state machine is a requirement, **not an implemented acceptor**. Sender
backpressure may retry only a definitely-unsent whole packet. A partial successful
rights transfer, ambiguous outcome, duplicate reply/Ready, wrong role/binding or
mixed version is terminal. There is no retry of an uncertain transfer, no
downgrade, no accepted trailing packet and no restoration of a retired bootstrap.
The isolated successor transport above supplies explicit selection, not the
remaining authenticated application/Ready acceptor. Do not add Ready to the
existing v1 hello/control grammar or accept it on plaintext IPC.

The same original parent BOOTTIME deadline covers transfer, TLS/suite, synchronous
toolkit work and readiness acceptance. A received packet or mapped bit never
resets it. The receiver keeps its own independently bounded parent-lifetime
checks; neither side trusts a wire timestamp. Cancellation, expiry, lock/suspend,
provider/session loss, peer exit or uncertain cleanup closes views/protocol and
requests stop of the exact owned child, retaining the exclusive reaper until
cleanup is confirmed. A buffered Ready cannot revive that owner. Successful
Ready does not end supervision, unlock, release a private view or authenticate
a human. The current in-process startup notification remains evidence only.

## Entry, review and acceptance limits

The planned successor starts with the same confined no-argument, empty-environment,
cwd `/`, null-output entry and only its bootstrap on stdin. Display rights arrive
after entry through the explicit successor offer, not as surplus inherited fds.
This requirement does not create the missing environment-free GTK adoption API.
The existing `LinuxGuiPeerV1`, helper and four-FIFO offer remain byte-for-byte and
behaviorally unchanged; cross-version decoding must fail rather than negotiate.

Before implementing capability delivery, review the exact records, independent
installed artifact/provider policy, receiver/toolkit ownership contract, ancillary
cleanup, transcript/suite join and original-deadline owner together. Independent
security review and actual native acceptance are separate from agent review.
Required later integration tests include mixed versions, malformed/truncated
ancillary data, wrong/missing/duplicate rights, replayed/stale bindings, buffered
rights during cancellation, surviving aliases, lost provider/parent, pre/post
adoption substitution, wrong-window/late Ready, event floods and real desktop
lock/suspend. Compiler/codec tests cannot satisfy those runtime obligations.

The compositor and graphics stack necessarily handle rendered pixels. Local
display-capability transfer is not E2EE or encrypted compositor memory. Application
IPC remains encrypted; no claim is made against compromised trusted endpoints,
authorized screenshots or physical observation. This does not establish physical
key/data separation or complete the distributed text/media/storage product.
