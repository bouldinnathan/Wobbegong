# Experimental secure-client response/control syntax v1

Status: **experimental codec evidence only**, 2026-09-10. This separate opt-in
syntax allocation supplies 10 response records, 31 view payloads, five controls
and a fixed-suite hello. It does not implement peer admission, protocol
negotiation, resource issuance, a native dispatcher or a production client.
The [response/resource contract](../../SECURE_CLIENT_RESPONSE_CONTRACT.md)
still has unimplemented ownership and authorization requirements.

The exact [registry](registry.v1.json), [CDDL](response-v1.cddl) and
[synthetic vectors](vectors.v1.txt) accompany the dependency-free, allocator-free
[Rust codec](../../../crates/secure-client-contract/README.md). Registry data is
not interpreted by the runtime. The existing
[command-v1 domain, version and bytes](../secure-client-v1/README.md) are unchanged;
controls are not added command opcodes or extensions of synthetic stdio.

## Domains and exact envelopes

All domain values below are ASCII **byte strings**, not text strings.

| Domain suffix after `org.wobbegong.secure-client.` | Exact ordered map |
| --- | --- |
| `response` | `{0: domain, 1: 1, 2: attachment, 3: response-kind, 4: arguments}` |
| `control` | `{0: domain, 1: 1, 2: attachment, 3: control-number, 4: control-kind, 5: arguments}` |
| `protocol` | `{0: domain, 1: 1, 2: attachment, 3: role, 4: lane, 5: 1}` |

Suite 1 declares exactly command-v1 plus these response/control-v1 grammars.
Roles are Core=1 and Gui=2; lanes are Control=1 and Data=2. The hello parser
checks only this declaration. A future admitted owner must exchange it on
**both encrypted lanes**, bind the attachment and actual peer role/lane to the
authenticated transport, and require the exact supported suite without fallback.
It must complete pair readiness before dispatch, account for independent lane
arrival order with bounded retention, and close on downgrade, duplication or
inconsistent declarations. None of that state machine is supplied here.
A matching hello never authenticates the sender or enables cleartext fallback.

Use shortest, definite CBOR encodings and the exact increasing unsigned integer
keys. No duplicate, missing, unknown, unordered or trailing fields; no negative
integers, tags, floats, indefinite values or null. Boolean values are permitted
only in the two declared lifecycle terminal fields and revocation-preview
current-device field and history-import completion field. Optional fields are **omitted**, never null/zero/empty
alternatives. Text is strict UTF-8 measured in bytes, with no normalization;
emoji, combining forms and control characters remain literal untrusted data.

The complete response is at most 65,536 bytes. Small control-lane responses,
GUI controls and hello records are at most 1,024 bytes. Grammar depth is at most
five nested containers and the Rust reader admits at most 1,024 item heads.
Parsing is finite and nonrecursive. Pages contain at most 64 complete messages;
the full encoded size still applies. No 64-times-8192 exception is allowed.

Attachments and correlation tokens are exact nonzero 16-byte strings. Typed
references reuse command-v1: a kind byte 1–15 plus a nonzero 16-byte opaque
value. Their width, kind and nonzero check prove no issuance or ownership.
Displayed safety codes/device identifiers are exactly 32 bytes, including
all-zero as structurally possible; cryptographic verification is not a parser
predicate. Request/control numbers and projection generations are nonzero u64;
update/end sequences are 2..u64::MAX. Installation sequence is always one.

## History import progress (2026-10-11)

Ordinary view 27, `HistoryImport`, maps to Begin/Append/Finish commands 28–30.
Its exact payload is `{0: history-candidate-ref, 1: received-bytes,
2: total-bytes, 3: complete}`. Total is 1–147456, received is 0–total, and
`complete: true` additionally requires received equal to total. The last byte
alone does not finish an upload: received may equal total while complete is false.
This Boolean reports frozen upload bytes, never cryptographic validity, a human
comparison, a verified-contact decision or a persistent pin. Reference kind is
9, never a contact, conversation or confirmation intent. Only the separately
admitted owner can establish issuance, publication, original expiry and scope.

## Contact-operation recovery addition (2026-10-12)

View 28, `ContactOperationList`, is `{0: entries, ? 1: cursor-ref}`. There are
0–32 entries, each `{0: contact-operation-ref, 1: ordinal, 2: peer-identity,
3: phase}`. Ordinals are 1–32 and strictly increasing; operation references are
distinct. Peer identities are literal 32-byte commitments and may repeat. Phases
are Prepared=1, Applied=2, AlreadyApplied=3 and Abandoned=4. They describe historical
journal state, not current contact verification or an authorization to retry.
A cursor is permitted only with 32 entries and must have a distinct opaque name
from every entry. Lower caller page and full-record bounds continue to apply.

View 29, `ContactAbandonmentPreview`, is `{0: intent-ref, 1: contact-operation-ref,
2: peer-identity}` for one exact Prepared target. View 30,
`ContactAbandonmentOutcome`, is `{0: contact-operation-ref}` and means only that
the historical entry was abandoned; no contact pin is installed or removed.
Typed operation references use kind 14, distinct from sends (6) and contacts (2).
The registry maps commands 31–33 only to their respective views 28–30.

Command 34 `RegisterRecoveryCandidate` maps to view 31
`RecoveryCandidate`: `{0: recovery-candidate-ref, 1: bstr .size 32,
2: expiry-bucket}`. This is only the result of candidate registration syntax;
the candidate reference is untrusted and remains scoped to its issuing session.

Command 33 is persistent: successful terminal syntax requires Committed; a refusal
must preserve possible effects. Commands 31–32 have NotApplicable effect syntax.
The core/native owner must separately prove fresh authentication, exact preview
confirmation, current custody/CAS and checked publication. Parsed fields establish
none of those facts; no approval Boolean, stored ceremony or raw journal ID is
accepted here. The new commands remain unavailable in the live core.

## Response records and views

The registry fixes each field's key, type and selector. Record IDs and lanes:

| ID | Record | Lane |
| --- | --- | --- |
| 1 | RequestRejected | Data |
| 2 | RequestAccepted | Data |
| 3 | TerminalNotice | Data |
| 4 | ViewReady | Data |
| 5 | ViewDelivery | Data |
| 6 | ViewUnavailable | Control |
| 7 | ObservationUpdate | Data |
| 8 | ObservationEnded | Control |
| 9 | Invalidation | Control, reserved invalidation slot |
| 10 | ControlReceipt | Control |

These lane labels and `requires_reserved_control()` are classification only:
decoding does not know which encrypted lane delivered bytes, reserve a queue,
authenticate an attachment, enforce counter order or clear a renderer.

`ViewDelivery` arguments contain control number, view token, generation,
remaining-age-ms (1–5000), view kind and the exactly matching payload map.
The lifetime is still bound to original capture and consume start; decoding
this asserted remaining budget does not authenticate it or restart a deadline.

View IDs 1–23 and 26–31 are ordinary command results; 24 is `LifecycleObservation`
with state and terminal bit; 25 is `DeliveryObservation` with operation reference
and delivery state. These update payloads do not contain a new subscription or
invent a new application result. `ViewReady` must match its command according to
this fixed command-1-through-34 view sequence:

`1,2,3,3,2,4,5,6,7,8,9,10,11,12,13,14,15,13,16,17,18,19,20,21,22,23,26,27,27,27,28,29,30,31`.

`ObservationUpdate` accepts only kind 24 or 25. A future owner must also match
the exact subscription's kind, generation, authority, sequence and view token.
Installation refuses an already-terminal native source; its initial view has no
terminal field and must not silently drop terminal state. A terminal later
projection must invalidate/end according to the owner contract.

End reasons are Stopped=1, AuthorizationLost=2, ProfileChanged=3, Unavailable=4,
Fenced=5, Expired=6 and SequenceExhausted=7. When sequencing is implemented,
reserve the final available sequence for ending rather than wrapping. Terminal
true in a lifecycle update or invalidation permits only Unavailable or Fenced;
terminal false permits all five native lifecycle states.

### Conversation-list addition (2026-09-17)

Ordinary view 26, `ConversationList`, maps only to command 27,
`ListConversations`. Its payload is `{0: [entries], ? 1: cursor-ref}`.
Each entry is exactly `{0: conversation-ref, 1: ordinal, 2: peer-identity}`:
a nonzero kind-3 reference, a page-local ordinal 1–32 and a literal 32-byte
public peer identity. There are 0–32 entries, also subject to the caller's
lower page-item and full-record limits. Ordinals strictly increase; reference
opaque values and peer identities are each unique within the page. Identity
bytes, including all-zero, are structurally possible but **not cryptographically
verified** by this parser. No ordinal or identity is lookup authority.

The optional cursor is kind 4 and its opaque value must differ from every
conversation reference. An empty page may retain a cursor: empty does not mean
end-of-catalogue. The future native projection must preserve the exact bounded
snapshot continuation and must not invent or silently omit it. This syntax
does not establish continuation validity or identity continuity across pages.

Peer identities expose contact relationships when this private payload is
disclosed; they must not enter logs, discovery records or public diagnostics.
An eventual authorized renderer may display them as inert data, never as a new
verified-contact badge. Wire encryption cannot protect bytes from a compromised
authorized endpoint or OS. This codec neither issues refs nor joins native
custody/private-output authority. The live core still refuses command 27.

Older IDs and vectors remain unchanged; older strict codecs reject view 26.
No control, observation kind, hello suite, secure-v1 format or production gate
changes. Experimental syntax extension is not negotiated runtime availability.

### Additional shape predicates

- Persistent commands are 3,4,10,15,18,20,22,24. Their terminal effect cannot be
  NotApplicable; other commands must use NotApplicable. Succeeded has no refusal
  and requires Committed for persistent commands. Refused requires a refusal and
  can still report Committed or Indeterminate. An optional view token can occur
  with either completion, but only a future authorized owner may issue it.
- Profile arrays have 0–4 entries, strictly increasing ordinals 1–4 and distinct
  opaque profile references. Message arrays have 0–64 entries and strictly
  increasing ordinals 1–64; body length is 1–8192 bytes. An optional owned-event
  reference is permitted only with SelfAuthored, never Peer. This does not prove
  the claimed author or grant deletion authority.
- Recovery selections contain 1–32 conversation references, strictly increasing
  by opaque value, with no duplicates. Inclusive u64 range start must not exceed
  end. Live/tombstone counts are u32; zero is allowed.
- Search query is 1–256 UTF-8 bytes; deletion preview is 0–256. Contact comparison
  has constant unconfirmed=0. Deletion preview/outcome have constant
  remote-erasure-not-guaranteed=0. Subscription install sequence is constant 1.
- Diagnostics enforce profiles≤4, pending≤8, retained requests≤64, views≤8,
  subscriptions≤2, resource references≤256 and pending≤retained requests.
- Profile navigation requires only the profile reference; conversation requires
  only the conversation reference; settings/dismiss require neither. No action
  URI, shell, network request or executable string exists in the result.
- CancelledBeforeEffect permits NotApplicable or NotApplied. CancellationRequested
  cannot assert NotApplied. UnknownTarget requires Indeterminate. AlreadyTerminal
  permits any of the four effects. These restrictions do not establish the truth
  of a cancellation, commit, cleanup or recipient-ACK claim.

CDDL expresses the bounded field grammar; these cross-field, reference-kind,
nonzero, canonical-order, byte-limit and authorization distinctions are required
in addition to CDDL. CDDL alone is not the acceptance oracle.

## Independent controls

Control IDs are ConsumeView=1, ReleaseView=2, AcknowledgeTerminal=3,
StopObservation=4, ReleaseResource=5. Arguments use exact token/reference shapes
in the registry. ReleaseResource excludes Request-kind references: terminal
requests have their separate exact acknowledgment. Rejecting release of a
selected profile, resolving references and preventing foreign-owner effects
belong to the future owner, not syntax validation.

ConsumeView receives ViewDelivery or ViewUnavailable, never ControlReceipt.
An applied StopObservation emits one ObservationEnded, not a second receipt;
missing/refused targets can receive NoCurrentTarget/Refused ControlReceipt.
Thus ControlReceipt forbids ConsumeView entirely and StopObservation+Applied.
Other controls may use Applied, NoCurrentTarget or Refused. Receipts require no
recursive acknowledgments and never acknowledge a message or storage durability.

## Borrowed Rust seam and verification

Enable `response-contract-evidence`; this implies only
`command-contract-evidence`, not runtime admission. Defaults still expose no
codecs. `UntrustedResponseEnvelopeV1`, `UntrustedControlRequestV1` and
`UntrustedProtocolHelloV1` constructors preflight syntax and complete record size.
`UntrustedViewV1` and `UntrustedResponseV1` remain unauthenticated assertions.

The `decode_canonical_response_v1`, `decode_canonical_control_v1` and
`decode_canonical_protocol_hello_v1` functions borrow their input. Response
limits can lower, never raise, record/text/page ceilings; small-record decoders
accept a maximum from 1 through 1024. Parallel `encoded_*_len_v1` and
`encode_*_into_v1` functions preflight before any output writes. Invalid input or
short buffers leave the entire output unchanged; unused output tails stay intact.
Only the returned written prefix is a record, with no implicit padding.

Decoded arrays retain borrowed validated encoded slices; indexed access reparses
a bounded prefix (at most four profiles or 64 messages). Payload wrappers have
redacted Debug and no implicit Clone/Copy. Closed selectors/errors may be copied.
Errors contain only closed categories. None of this encrypts/erases caller memory,
retracts returned plaintext, proves current authority or permits logging tokens.

The separate [Python oracle](../../../scripts/validate_secure_client_response_wire.py)
checks structure without Rust execution. Vectors use `ok|label|hex` or
`bad|label|hex`, not executable expressions. Input is bounded to 2 MiB, 512
physical LF-separated lines, 131,150 bytes per line and 256 uniquely labelled
data rows. Rows are processed incrementally. Decoded rows are ≤65,536 bytes
except at most one 65,537-byte negative boundary vector; parser bounds never rise.

Tests cover every record/view/control/command mapping, borrowed encoding, exact
limits, cross-field contradictions, wrong reference kinds, malformed optional
fields, canonicality and redacted diagnostics. Structural agreement is not
qualified independent security review, encryption interoperability, native GUI
execution or production readiness. Resource owners, admission/negotiation state,
fresh human authentication and the native/renderer lifetime join remain next.


## Contact invitation chunks

Ordinary view 32, `ContactInvitation`, is the view family for invitation issue/read commands 35–36 and carries an opaque invitation reference, byte offset, total size, one nonempty chunk of at most 32 KiB, and a completion flag. Total file size is capped at 147,988 bytes; the final flag must match the chunk end. Command 37, `ReleaseContactInvitation`, may succeed only as a terminal-only cleanup acknowledgment: `Succeeded`, `NotApplicable`, no refusal and no view token. It emits no empty invitation chunk and neither revokes the signed invitation nor claims erasure of saved, GUI, peer, or allocator-retained copies. This syntax does not grant file access or prove invitation contents.
