# Secure-client command/response contract evidence

This dependency-free `no_std` library implements **untrusted protocol syntax**,
not an IPC server, authentication provider or callable native client. Its
default build contains no codec; `SECURE_CLIENT_RUNTIME_ENABLED` is always false.
Enable `command-contract-evidence` explicitly to use the separate experimental
[command domain, CDDL and vectors](../../docs/schemas/secure-client-v1/README.md).
It changes no existing synthetic logical API or frozen stdio protocol.

All 37 proposed commands have fixed argument shapes. Decoding borrows caller
bytes; encoding preflights and writes into caller-owned storage. The crate
imports no allocator and has no filesystem, network, OS, crypto or native-core
dependency. Request/reference values remain forgeable syntax candidates:
parsing proves neither user authentication nor ownership, contact verification,
request sequencing, message delivery or a performed operation. The separate
[admission contract](../../docs/SECURE_CLIENT_ADMISSION_CONTRACT.md) is still
required before dispatch; its provider, bootstrap, resource registry and native
GUI join remain unimplemented.

The additional `response-contract-evidence` feature implies command syntax and
adds separate [response/control/hello domains, CDDL and vectors](../../docs/schemas/secure-client-response-v1/README.md).
It covers all 37 command mappings, 30 ordinary views plus two observation-update
views, ten server records and five resource controls. Bounded borrowed parsing,
closed selectors and cross-field consistency cannot prove an effect, cleanup,
message author, recipient acknowledgment, token issuance or current permission.
The fixed-suite hello is syntax only, not a negotiation/admission implementation.

On 2026-10-12, commands 31–33 and views 28–30 add bounded historical contact
operation listing, an abandonment preview and an abandoned outcome. Kind 14 is a
dedicated contact-operation reference; it cannot substitute for a send or verified
contact. Historical peer identities may repeat, but operation references and
ordinals must be distinct/ordered. A continuation requires a full 32-entry page.
Abandonment requires a separate fresh authenticated confirmation in the admission
contract; no syntax field supplies it. Core dispatch remains unavailable. Older
positive encodings are preserved, and two negative allocation-boundary vectors
move to the next unknown selectors. No resource, record or clock ceiling increases.

On 2026-09-17, the experimental grammar adds `ListConversations` (command 27)
and `ConversationList` (view 26). All older allocations and vector rows remain
unchanged; older strict peers reject the new selectors. Pages borrow at most
32 entries with page-local ordinals, distinct conversation references and
distinct literal 32-byte peer identities, plus an optional distinct cursor.
This supplies restart-discovery syntax, not a reference issuer or authority:
the running core still returns `Unavailable`, even with profile/unlock features.


`renderer-startup-evidence` explicitly adds the separate
[renderer-startup suite syntax](../../docs/SECURE_CLIENT_RENDERER_STARTUP_V1.md)
and implies response/command syntax. Its two-lane hello and one-use Report/Accepted
records do not extend the legacy hello domain. Canonical decoding is not renderer,
compositor, human or private-output authority. Actual encrypted sequencing is
implemented separately in the opt-in Linux session owner, not this codec.

The independent `display-bootstrap-v2-evidence` feature adds the
[candidate display handoff v2](../../docs/SECURE_CLIENT_DISPLAY_HANDOFF_V2.md)
offer/reply and fixed-size encrypted-readiness **syntax only**. It has no dependency
on command/response features. Decoding borrows bounded input and encoding preflights
before touching caller output. Declared typed rights are not received descriptors;
certificates and digests are unverified bytes, and Ready is not admission. No
existing bootstrap, TLS suite, v1 command/control decoder, native operation,
default build or production gate is extended. Capability delivery, trusted GTK
adoption/provider, transcript verification and once-only readiness acceptance
remain unimplemented and require their own reviewed owner/runtime integration.

```rust
# #[cfg(feature = "command-contract-evidence")]
# fn example() -> Result<(), wobbegong_secure_client_contract::command::CommandWireErrorV1> {
use wobbegong_secure_client_contract::{
    command::{CommandDecodeLimitsV1, UntrustedCommandV1, UntrustedRequestV1},
    decode_canonical_command_v1, encode_command_into_v1,
};

let attachment = [1; 16]; // Synthetic example, NOT authenticated admission.
let request = UntrustedRequestV1::new(&attachment, 1, UntrustedCommandV1::Lock)?;
let mut buffer = [0; 128];
let used = encode_command_into_v1(&request, &mut buffer)?;
let parsed = decode_canonical_command_v1(&buffer[..used], CommandDecodeLimitsV1::default())?;
assert_eq!(parsed.request_id(), 1); // No lock operation has occurred.
# Ok(())
# }
# #[cfg(feature = "command-contract-evidence")]
# example().unwrap();
```

## Per-command syntax examples and version refusal

The executable `command` and `invitation_command` fixtures in
[command_codec.rs](tests/command_codec.rs) construct every example below.
`all_thirty_seven_constructors_match_independent_exact_encodings` compares each
with independently assembled canonical bytes, decodes it and re-encodes it.
Reference labels below mean synthetic references of the indicated kind, with
nonzero fixture bytes; they are not issued capabilities. All examples use the
same synthetic attachment and request ID 7. These examples cover the permitted
**syntax**, not permission to execute an operation.

| Selector | Command | Example arguments |
| --- | --- | --- |
| 1 | `ListProfiles` | none |
| 2 | `SelectProfile` | profile: `Profile` |
| 3 | `CreateIdentity` | none |
| 4 | `ResumeInitialization` | none |
| 5 | `Unlock` | none |
| 6 | `Lock` | none |
| 7 | `ObserveLifecycle` | none |
| 8 | `Detach` | Empty map, or `{0: 1}` to request recovery after detach |
| 9 | `VerifyContact` | invite: fixed fixture bytes; history: `HistoryCandidate` |
| 10 | `ConfirmContact` | intent: `Intent` |
| 11 | `SelectConversation` | contact: `Contact` |
| 12 | `ReadPage` | conversation: `Conversation`; count: 64; cursor: `Cursor` |
| 13 | `Search` | conversation: `Conversation`; query: "query"; count: 1; no cursor |
| 14 | `PrepareDraft` | conversation: `Conversation`; body: literal fixture text |
| 15 | `SendDm` | draft: `Draft` |
| 16 | `ObserveDelivery` | operation: `Operation` |
| 17 | `CancelPending` | request: `Request` |
| 18 | `Retry` | operation: `Operation` |
| 19 | `PrepareRecovery` | candidate: `RecoveryCandidate`; two distinct `Conversation` references; range: `Range` |
| 20 | `ConfirmRecovery` | intent: `Intent` |
| 21 | `PrepareRevocation` | device: `Device` |
| 22 | `RevokeDevice` | intent: `Intent` |
| 23 | `PrepareDeletion` | event: `OwnedEvent` |
| 24 | `DeleteOwned` | intent: `Intent` |
| 25 | `ExportDiagnostics` | none |
| 26 | `OpenExternalAction` | candidate: "inert:fixture" |
| 27 | `ListConversations` | count: 32; cursor: `Cursor` |
| 28 | `BeginHistoryImport` | `total_bytes`: 147456 |
| 29 | `AppendHistoryImport` | candidate: `HistoryCandidate`; offset: 0; bytes: "chunk" |
| 30 | `FinishHistoryImport` | candidate: `HistoryCandidate` |
| 31 | `ListContactOperations` | cursor: `Cursor` |
| 32 | `PrepareContactAbandonment` | operation: `ContactOperation` |
| 33 | `AbandonContactOperation` | intent: `Intent` |
| 34 | `RegisterRecoveryCandidate` | offer: "offer" bytes |
| 35 | `IssueContactInvitation` | direction: `Offer` (`Response` separately tested) |
| 36 | `ReadContactInvitation` | invitation: `ContactInvitation`; offset: 0 |
| 37 | `ReleaseContactInvitation` | invitation: `ContactInvitation`; success is terminal-only (`NotApplicable`, no view) |

There is no automatic migration or version fallback in this codec. The
`every_command_refuses_other_versions_without_migration_or_fallback` regression
checks versions 0, 2, 255 and the maximum unsigned 64-bit value for all 37
commands, requires `UnsupportedVersion`, then verifies the original v1 bytes
still round-trip unchanged. Existing vector and selector tests retain the
closed v1 allocation and canonical encodings. Synthetic stdio versions 1–4
are a separate protocol, not earlier versions of this secure command domain.

Borrowing and redacted Debug output do not erase plaintext from callers' buffers.
The input/output owners must provide retention, clearing, access control and
later lifecycle fencing; never log or advertise payloads or reference bytes.
This codec is not encryption or permission to use an unencrypted channel.

```sh
cargo test --locked --offline -p wobbegong-secure-client-contract
cargo test --locked --offline -p wobbegong-secure-client-contract --features command-contract-evidence
cargo test --locked --offline -p wobbegong-secure-client-contract --features response-contract-evidence
cargo test --locked --offline -p wobbegong-secure-client-contract --features renderer-startup-evidence
cargo test --locked --offline -p wobbegong-secure-client-contract --features display-bootstrap-v2-evidence
cargo clippy --locked --offline -p wobbegong-secure-client-contract --all-targets --features command-contract-evidence -- -D warnings
python3 -B scripts/validate_secure_client_wire.py
python3 -B -m unittest scripts.test_secure_client_wire -q
python3 -B scripts/validate_secure_client_response_wire.py
python3 -B -m unittest scripts.test_secure_client_response_wire -q
```

Commands run from the repository root. These establish syntax/structural
evidence, not qualified independent security review, a selected GUI framework,
production readiness, physical key/data separation, or expanded platform gates.
