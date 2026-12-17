# Experimental secure-client command encoding

Status: **command-codec evidence only**, 2026-09-10. This is a disjoint local
client/core command domain, not the Linux Secure Text event/carrier registry,
an encrypted IPC transport, user authentication, a callable GUI API, or the full
Step 09 command/view freeze. Existing synthetic logical API 1.0 and stdio v1–v4
are unchanged. All runtime catalogue commands remain unavailable.

The [registry](registry.v1.json) fixes this experimental domain/version and the
34 command numbers. The [CDDL](command-v1.cddl), rules below and
[vectors](vectors.v1.txt) together define command syntax. The
[admission contract](../../SECURE_CLIENT_ADMISSION_CONTRACT.md) still governs
authority, lifetime, confirmation and future integration. Neither parsing nor
an opaque reference establishes any of those properties.

## Domain and deterministic representation

Every request is exactly a six-entry definite map, with numeric keys in order:

| Key | Exact meaning |
| --- | --- |
| 0 | Byte string containing exactly ASCII `org.wobbegong.secure-client.command` |
| 1 | Unsigned version 1 |
| 2 | Nonzero 16-byte attachment incarnation supplied by the caller, to be checked against authenticated admission later |
| 3 | Nonzero unsigned 64-bit request number, to be checked against live attachment sequencing later |
| 4 | Unsigned command number 1–34 from the registry |
| 5 | Exact operation-specific argument map from the CDDL |

This domain is not a secure-v1 schema ID or HPKE profile. Field 0 has a distinct
type and literal domain; secure-v1 objects and existing JSON/stdio records must
be rejected, not normalized or detected as a fallback. The future authenticated
channel must bind this exact domain, version, direction and admitted attachment
before dispatch. Transport handshake/direction/peer authentication and response
schemas remain unimplemented. A codec call is not permission to send plaintext
over any channel, even local IPC.

Adopt the canonical restrictions of
[ADR 0016](../../adrs/0016-schema-language-and-canonical-encoding.md): shortest
definite integer/length heads; ordered unsigned allocated map keys; no extra,
duplicate or missing fields; no negative values, tags, floats, booleans, null,
indefinite lengths or trailing bytes. Only the declared recovery array and text
fields are permitted. Maximum structural depth is three and maximum decoded
item count is 51 (root map and each key/value/container/array element count).
The fixed nonrecursive grammar enforces these structural ceilings directly.

The CDDL places command alternatives inside one parenthesized group following
the common header. Its opcode discriminator uses `=>`, not the implicit cut
introduced by `:`; a different opcode must be able to try the next alternative.
See [RFC 8610 group/cut semantics](https://www.rfc-editor.org/rfc/rfc8610.html#section-3.5.4).
The byte-level decoders additionally enforce canonical map order, which CDDL's
map data model alone does not enforce.

The complete command is at most 65,536 bytes. Draft text is 1–8192 UTF-8 bytes;
query 1–256; action 1–2048; candidate invite 1–512 opaque bytes; page count 1–64.
Count UTF-8 bytes, not characters. Valid Unicode including combining forms,
emoji and control characters remains literal data without normalization. Text
is not executable markup, a log string or a native NUL-terminated argument.
Rendering/action policy belongs to the later core/shell join, not this codec.
An invite's size/encoding as an opaque byte string does not authenticate or
even decode the embedded invite; the reviewed native parser must do that later.

Optional page cursors are absent when unused. An empty, null, zero-filled or
sentinel cursor is not another representation of omission. Every empty-argument
operation uses exactly an empty map; there is no extension/credential map.
There are no GUI clock values, lifecycle observations, paths, keyring handles,
private keys, route records, authentication receipts or "verified" Booleans.

## Conversation discovery addition (2026-09-17)

Command 27, `ListConversations`, has arguments `{0: count, ? 1: cursor-ref}`,
where count is 1–32. It asks for existing one-to-one conversations under a
future currently unlocked, admitted profile; it cannot choose a raw peer,
root, repository path, source, clock or credential. The optional cursor must
be a nonzero kind-4 reference, absent rather than null when unused.

Its ordinary result is `ConversationList` (view 26) in the separate response
domain. The internal native catalogue exists, but the issued-reference table,
fresh private-output admission and live command integration do not. The core
therefore still refuses this command with `Unavailable`. It is read-only and
has no persistent-effect disposition or observation subscription.

This is an additive allocation in an unfrozen experimental grammar. Existing
opcodes and all older vector rows are unchanged. An older strict codec rejects
command 27; a matching suite declaration is not feature negotiation or permission
to reinterpret it as another command. No downgrade or plaintext fallback exists.

## Bounded history import addition (2026-10-11)

| Command | Exact arguments |
| --- | --- |
| 28 `BeginHistoryImport` | `{0: total-bytes}`; total is 1–147456 |
| 29 `AppendHistoryImport` | `{0: history-ref, 1: offset, 2: bytes}`; 1–32768 opaque bytes |
| 30 `FinishHistoryImport` | `{0: history-ref}` |

The decoder requires offset plus chunk length at most 147456. The opt-in core
additionally requires the exact next offset and a full 32768-byte chunk, except
the final exact remainder. It reserves zeroizing storage before accepting bytes,
permits at most four uploads within the existing attachment budget, and retains
the original Begin request's thirty-second deadline. Append/Finish cannot renew it.
References are issued by that core and become usable only after accepted delivery
of their progress view. No path, arbitrary provider, claimed root or GUI timestamp
is accepted. Finish freezes complete bytes; it does not parse or verify history,
confirm a human comparison, pin a contact or authorize sending. The matching
response is ordinary `HistoryImport` view 27, with no persistent effect.

These selectors extend the unfrozen experimental grammar. Older strict codecs
reject them; existing selectors and earlier vector bytes remain unchanged. There
is no fallback. Installation requires the exact same core's completed-unlock
catalogue handoff, and production availability/review gates remain false.

## Contact-operation recovery addition (2026-10-12)

| Command | Exact arguments |
| --- | --- |
| 31 `ListContactOperations` | `{? 0: cursor-ref}`; no cursor starts a fixed bounded page |
| 32 `PrepareContactAbandonment` | `{0: contact-operation-ref}`; kind 14 only |
| 33 `AbandonContactOperation` | `{0: intent-ref}`; kind 8 only |
| 34 `RegisterRecoveryCandidate` | `{0: bstr}`; 1–512 bytes containing an untrusted canonical signed recovery offer |

These map to views 28–30. Listing requires completed unlock; preparing a preview
does not authorize mutation. Abandonment requires fresh authentication and
confirmation for that exact preview under the admission contract. No command
carries approval Booleans, raw journal identifiers, native state paths, store
anchors or a replacement target. The core continues to refuse all three commands
until the resource/authentication/output join exists. Old prompt receipts and
operation references cannot authorize retry or contact installation.

This additive experimental allocation preserves older positive encodings. The
negative `history-unknown-command` vector now uses command 34 because 31 is
allocated; the response/control unknown-kind vector similarly moves from 14 to 15.
Existing versions and byte/depth/item limits remain unchanged. Older strict codecs
refuse new selectors; no fallback or authority follows from a matching suite.

## Typed but untrusted references

Each reference is exactly a 17-byte string: one kind byte followed by a nonzero
16-byte opaque value. The kind is fixed by its argument position:

| Kind | Meaning | Kind | Meaning |
| --- | --- | --- | --- |
| 1 | Profile slot | 8 | Prepared confirmation intent |
| 2 | Verified-contact selection | 9 | Core-owned public history candidate |
| 3 | Conversation selection | 10 | Recovery candidate |
| 4 | Page cursor | 11 | Recovery range selection |
| 5 | Prepared draft | 12 | Device selection |
| 6 | Durable operation | 13 | Owned-event selection |
| 7 | Live request cancellation target | 14 | Historical contact operation |

The words "verified", "owned" and "durable" describe the **required future
lookup**, not a fact established by these bytes. A valid kind-tagged value is
still forgeable untrusted input. The core must match owner/profile generation,
object type, issuance, current authorization, immutable target and lifetime.
Unknown references or cross-kind/cross-owner reuse must refuse there. This crate
does not create a registry, mint capabilities, prove issuance, compare owners,
enforce request order, open a store or perform a command.

`PrepareRecovery` carries a recovery-candidate reference, a nonempty array of
at most 32 conversation references, and one range-selection reference. Array
references must be strictly increasing by their 16 opaque bytes, excluding
duplicates. Reject unsorted input rather than sorting during decoding. This is
an unordered selection set with one core-issued inclusive range; it is not a
list of supplied account IDs, raw timestamps or caller-selected history bytes.
The 32-selection bound matches the existing core recovery ceiling. Core lookup
must check that all selected objects/range belong to this exact candidate.
Source recovery only; target enrollment/restore needs a separate future shape.

Large history/recovery resources cannot bypass the command bound. Their opaque
references require a separately reviewed resource owner/ingress; that owner and
its GUI selection views are not implemented. No automatic legacy-store or
legacy-history migration is introduced.

## Rust seam and memory ownership

Compile `wobbegong-secure-client-contract` with `command-contract-evidence`.
It is `no_std`, has no dependencies and imports no allocator. Defaults expose
only the closed `SECURE_CLIENT_RUNTIME_ENABLED` constant. The public seam is:

- `UntrustedReferenceV1::new(kind, &opaque_16_bytes)` and
  `RecoveryReferencesV1::new(&references)` validate shape/order only.
- `UntrustedRequestV1::new(&attachment_16_bytes, request_id, command)` validates
  the fixed argument grammar. `UntrustedCommandV1` is the 37-variant borrowed
  command enum; `CommandKindV1` and `ReferenceKindV1` are closed selectors.
- `decode_canonical_command_v1(bytes, CommandDecodeLimitsV1)` returns a borrowed
  `UntrustedRequestV1`; `CommandDecodeLimitsV1::new(record_limit, text_limit)`
  can lower, never raise, the hard whole-record and draft ceilings.
- `encoded_command_len_v1(&request)` validates/counts without allocation.
  `encode_command_into_v1(&request, output)` checks the exact required length
  before writing, returns bytes written, and leaves an insufficient buffer
  unchanged. Only that returned prefix is the record; no implicit padding.

Decoded text, invites, attachment and reference bytes borrow the original
input. Recovery lists borrow their validated fixed-width CBOR items instead of
allocating a vector. Constructors borrow caller data; encoding writes into a
caller-owned buffer. Public payload/reference/request/list Debug output is
redacted; no implicit `Clone`/`Copy` is supplied for these wrappers. Closed
selector/error enums contain no payload and may be copied. Errors contain only
a stable category, no bytes, paths, offsets, IDs or backend text.

Borrowing does not encrypt memory, erase caller buffers, authenticate input,
fence already returned data or enforce GUI response lifetimes. Callers own
plaintext clearing and must keep both input and output out of logs/discovery.
This crate is syntax preparation for a reviewed boundary, not that boundary.

## Verification and next work

The separate [Python structural oracle](../../../scripts/validate_secure_client_wire.py)
must validate the same fixed grammar without executing Rust or building a
generic recursive CBOR tree. Published rows use `ok|label|hex` or `bad|label|hex`;
no executable fixture expressions, imports or referenced private files are
allowed. The offline vector file is bounded to 2 MiB, 512 LF-separated physical
lines, 131,150 ASCII bytes per line and 256 uniquely labelled data rows. Lines
are processed incrementally, not split into a whole-file object list. Each
decoded row is at most 65,536 bytes except for at most one 65,537-byte negative
boundary vector; this exception never raises the command parser's limit.
Tests need one positive trace for every command and adversarial
mutations, truncation, declared lengths, unknown domain/version/opcode, optional
cursor encodings, reference-kind confusion, Unicode, recovery ordering, exact
limits, borrowed ownership and redacted errors. Structural agreement is not
cryptographic interoperability or qualified independent review.

Separate [response/control/hello syntax](../secure-client-response-v1/README.md)
now exists behind another explicit feature, without changing these command-v1
bytes. Current-owner sequencing, trusted resource/profile admission, encrypted
IPC/bootstrap, fresh user authentication and native GUI dispatch remain open.
No production gate, bot permission, compute/contribution
moratorium or physical key/data separation requirement changes here.
