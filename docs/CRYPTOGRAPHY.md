# Cryptography

Wobbegong has no production cryptographic implementation yet. The executable
Rust crates accept synthetic ciphertext and injected verification hooks so that
state-machine boundaries can be tested without inventing placeholder security.
Nothing in this repository should currently protect sensitive communications,
valuable credits, or hostile workloads.

This document defines the required cryptographic responsibilities and the gates
for selecting reviewed implementations. It does not assign final algorithms,
cipher suites, parameter sets, or production key formats.

The purpose-scoped profile, implementation-manifest, key-lifecycle, and
selection process is proposed in
[`ADR 0014`](adrs/0014-cryptographic-suite-and-key-lifecycle.md). It remains
unaccepted and adds no cryptographic dependency or production suite.

## Security objectives

The future cryptographic layer must provide:

- endpoint confidentiality and integrity for native messages, files, semantic
  metadata, and encoded media before any carrier or payload service sees them;
- authenticated portable identities with separately generated, revocable device
  keys;
- forward secrecy and post-compromise recovery for live group protocol secrets
  when the selected protocol and actual secret deletion permit it;
- cryptographic separation between content, identity, route, recovery,
  connector, contributor, and optional settlement roles;
- replay-, cross-context-, and downgrade-resistant transcripts;
- canonical encodings and domain separation for every signature, commitment,
  proof, key derivation, and nullifier; and
- recoverable, testable key rotation without silently granting new devices old
  private history.

The layer cannot prevent endpoint compromise, recipient copying, screenshots,
malicious authorized members, traffic analysis, denial of service, loss of all
recovery material, or disclosure after a user deliberately exports plaintext.
Encryption is not anonymity and does not make ciphertext or metadata legally
unregulated.

## Current executable boundary

`wobbegong-protocol` begins after encryption. A `CiphertextFrame` constructor
accepts bytes and a bounded suite label, but does not verify that either came
from cryptography. No plaintext accessor exists at the carrier boundary.

`wobbegong-messaging-core` can orchestrate only those opaque envelopes and has
no semantic-content, key, identity, room, filename, or decrypt API. Its public
constructor has no encryption-enable path: endpoint encryption, path wrapping,
encrypted local state, and production remote sending are literal `false`
capabilities, and queuing fails with `EncryptionUnavailable`. Unit tests use a
private synthetic permit solely to exercise delivery-state invariants. This is
fail-closed boundary evidence, not encryption evidence.

The accounting crates similarly use mandatory verifier traits and opaque proof
bytes. Their deterministic tests prove local validation order, conservation,
replay handling, and recovery behavior under injected decisions. They do not
provide signatures, zero-knowledge proofs, secure randomness, DKG, threshold
cryptography, BFT finality, hardware attestation, or a secure wallet.

No suite label in a test fixture is approved for production use.

## Key hierarchy and separation

The design requires distinct keys or capabilities for distinct purposes:

| Material | Normal holder | Must not authorize |
| --- | --- | --- |
| Portable root identity | User-controlled recovery/root boundary | Routine messages, routing, contribution, or settlement |
| Device credential/signing key | One enrolled endpoint | Root recovery, unrelated devices, or server operation |
| Room/group state secrets | Current authorized endpoints | Global identity, other rooms, or storage accounting |
| File-version key | Authorized recipients of one immutable version | Other files, versions, previews, or global deduplication |
| Live-media sender key | One sender/epoch in one call | Text history, other senders, calls, or epochs |
| Path/session wrapper key | One route/session epoch | Inner content, portable identity, or another carrier path |
| Recovery wrapping/share material | Authorized endpoint/guardian role | Live identity signing, room administration, or payload location |
| Connector credentials | Isolated operator connector or local secure storage | Native identity, room keys, or broad secret-manager access |
| Contributor/attester/validator keys | Explicit role-specific service | Messaging identity, content decryption, or another service plane |
| Optional wallet/settlement keys | Local encrypted wallet or reviewed signer | Room membership, moderation, or content decryption |

Derivation paths must include a protocol name, version, federation/community or
room scope where appropriate, role, sender/device, epoch/generation, and exact
purpose. Reusing one raw key across AEAD, signatures, commitments, routing, and
recovery is forbidden.

## Identity and device cryptography

The portable identity root is stable across hosting changes but should not be a
global public tracking identifier. It signs narrowly scoped device enrollment,
revocation, alias/hosting bindings, and recovery-policy transitions rather than
ordinary chat traffic.

Each device generates its own key material in the best available platform
secret store. Device credentials bind algorithm/version, public keys, purpose,
creation and expiry/rotation information, and the current root-authorized device
state. A new device must verify the latest device list through the selected
consistency/witness mechanism before it becomes trusted.

First-contact verification remains subject to TOFU or bootstrap compromise
unless users compare a safety code, scan an authenticated invite, pin a root,
or obtain a sufficiently independent witnessed checkpoint. Documentation and UI
must state which path was used.

Final signature, key-agreement, passkey, hardware-key, and transparency
libraries remain Phase 0 decisions. They require maintained upstream projects,
canonical vectors, constant-time review where relevant, platform support, and a
credible migration story.

## Invitations, direct messages, and offline mailboxes

Private invitation material is encrypted either to an already verified
recipient/contact key or under a cryptographically random single-use secret
with at least 128 bits of entropy delivered out of band. A human-memorable or
short numeric code requires a reviewed PAKE to authenticate or establish a
separate high-entropy exchange; it is never used directly as an AEAD key.
Invitation statements are signed inside encryption and bind purpose,
participants, sequence, expiry, and one-use state. Candidate routes are
filtered before encryption so direct IP/ICE data appears only after the
required mutual consent. Without those prerequisites, only the explicitly
public minimal bootstrap handle may be disclosed.

The direct-message construction remains an owner and external-review decision.
It must specify forward secrecy and post-compromise recovery, authenticated
multi-device addition/removal, asynchronous and out-of-order delivery, replay,
loss, key/package freshness, state rollback, recovery, and history sharing.
HPKE delivery alone is not a ratchet and MLS group use is not assumed merely to
avoid making this decision.

An offline mailbox cannot depend on a live recipient handshake. Its separately
reviewed asynchronous wrapper must bind an expiring signed device route prekey
or rigorously specified conversation-schedule export to exact protocol,
recipient device, route, sender/authentication mode, membership epoch, expiry,
and replay context. It must cover multi-device recipients, prekey exhaustion
and replenishment, removal, key deletion, and the construction's forward-
secrecy/post-compromise limits. It never encrypts directly to the long-lived
portable root or claims the properties of a fresh live-session handshake.
Exact PAKE, direct-message, and mailbox profiles remain unselected under
[ADR 0014](adrs/0014-cryptographic-suite-and-key-lifecycle.md).

## Messages and group state

Restricted group messaging is expected to use a maintained implementation of
the Messaging Layer Security protocol, embedded in Wobbegong's separately
specified identity, authorization, event, history, and federation layers. MLS
does not by itself define room moderation, homeserver ordering, offline history,
backup, or carrier routing.

The surrounding protocol must bind:

- the Wobbegong room and membership epoch;
- verified device credentials and removal state;
- event identity and canonical semantic representation;
- content type, attachments, causal parents, and authorization context;
- downgrade policy and negotiated suite/version; and
- application-level replay/deduplication state.

Open-membership rooms, published streams, decrypting bots, recording, and
transcription have different recipient sets and must never display the same
security indicator as a restricted group.

Forward secrecy claims apply only to protocol secrets actually erased from all
relevant endpoints and backups. Exported or recovery-backed history remains
recoverable under the export/vault boundary and is not retroactively protected
by later MLS deletion.

## File and attachment encryption

Each immutable file version receives a fresh random master key and random
object identifier. The encrypted ordered manifest commits to the version,
plaintext length, chunk layout, each authenticated chunk digest/commitment,
content type needed for safe local handling, and any separately encrypted name,
caption, thumbnail, or provenance.

Chunk nonces or subkeys must be injectively derived from the file-version key
and canonical chunk index with a reviewed construction. Resume, retry, repair,
or multipath delivery may resend identical stored ciphertext; it must never
encrypt two different plaintext chunks under the same AEAD key/nonce pair.

Global plaintext hashing or convergent encryption is prohibited because it
leaks equality and enables confirmation attacks. Storage nodes receive only
already encrypted/padded objects or shards and scoped capabilities. Safe local
parsing, archive-bomb limits, media quarantine, and malware controls remain
necessary after decryption.

## Voice, video, and screen sharing

WebRTC/DTLS-SRTP protects hops but does not by itself keep an SFU from seeing
media. The intended media layer therefore adds endpoint protection for encoded
frames using a reviewed SFrame implementation or equivalent standardized
construction.

The complete binding must cover call/room context, sender identity, track,
codec configuration, key ID, epoch, frame counter, and the exact clear routing
metadata allowed to the SFU. A sender persists counter state safely or rotates
to a fresh sender key and key ID after uncertain recovery. A multipath retry may
resend the exact saved protected frame; it may not re-encrypt different encoded
content under the same key/counter.

Join, leave, device removal, recording, transcription, or addition of a
decrypting bot changes the authorized recipient set and requires an explicit
state transition and rekey. Recipient-controlled OS or hardware recording
cannot be prevented.

## Transport and path protection

QUIC/TLS, DTLS-SRTP, Tor, I2P, or a platform HTTPS connection is defense in
depth. Native content remains encrypted before that layer.

Each carrier path needs a fresh wrapper key and opaque path-scoped identifiers
so retries over two carriers do not expose correlation-identical outer bytes.
Authentication transcripts bind route policy, peer/device authorization,
protocol version, path epoch, and lane. A Tor/I2P-only policy cannot silently
fall back to direct IP, and a ciphertext-only path cannot fall back to carrier-
readable content.

The carrier still observes some endpoints, timing, sizes, direction, failures,
and service-specific account metadata. Padding reduces only selected size
leakage and does not create traffic-flow confidentiality.

## Recovery cryptography

`Local-first` keeps an encrypted history and OS/hardware-protected unlock
capability on an authorized endpoint. It supports offline use but inherits
endpoint compromise and backup exposure.

An optional `Remote-guarded` profile may split a cold-history wrapping
capability among separately scoped guardians. A normal threshold profile must
declare `(g,t,f_bg,f_ug)`, use `2 <= t <= g`, satisfy `t > f_bg` and
`t <= g-f_bg-f_ug`, and count at most one usable share index per indistinguish-
able operator/control bucket. `(1,1)` is labeled single-guardian escrow and
receives no threshold-security badge.

Recovery admission factors are separate from share custody. A factor accepted
by `t` guardians is a single admission boundary even if the key is split. A
recovering device authenticates a fresh challenge, the current recovery-policy
generation and revocations through the selected witness quorum, and receives
approved shares sealed to its fresh device key. Rotation creates a new wrapping
key, vault, commitments, shares, randomized role-local binding, and updated
bootstrap state; simply resharing the same compromised key is not rotation.

No recovery system can restore data after all authorized payload copies,
manifests, factors, and sufficient current shares are lost. An old vault plus an
already compromised old threshold remains exposed.

## Optional capacity-market cryptography

The accepted future market design calls for one fixed supply per opt-in
federation, mandatory shielded commitments and confidential values, one-use
purpose-bound nullifiers, requester escrows, service-specific verified
receipts, deterministic tax splits, permissioned finality, independent external
anchors, private quotes/bids, and scoped audit disclosure.

None of that cryptography is implemented. Existing recycling, mint, economics,
and clearing crates are valueless model/orchestration fixtures. The active
crypto-economic moratorium prohibits a live token, wallet, validator network,
auction, reward, slashing contract, bridge, or valuable/public market.

Uniform forced private reclamation remains a separate unsolved gate. Ordinary
shielded notes and spend nullifiers do not prove that a coordinator selected
uniformly from the complete live set. The first shielded profile must queue a
system-funded reward when its pool is empty. It may not fall back to transparent
holder tracking, inflation, or an unaudited accumulator/MPC construction.

## Downgrade and version policy

Every signed or authenticated transcript includes a domain separator and exact
protocol/suite version. Negotiation occurs inside the authenticated handshake,
and local policy supplies a minimum acceptable version and mode. Unknown
critical algorithms or fields fail closed.

Migration must specify old-key retirement, mixed-version membership, backup and
recovery conversion, rollback handling, transcript binding, and what happens
when a peer cannot preserve the room's declared security. Connectivity is not a
reason to switch to plaintext, weaken identity verification, expose direct-IP
candidates, or add an unapproved decrypting service.

## Secret storage and logging

The delivery sequence is Linux desktop, GrapheneOS, broader Android, then Apple.
The native wrappers must use Linux Secret Service/TPM where available, Android
Keystore with feature-probed StrongBox support, and Apple Keychain/Secure
Enclave where available, with a documented encrypted fallback and recovery
behavior. A platform API being present is not evidence that every key is
hardware-backed.

Logs, metrics, crash reports, support bundles, and tracing must exclude private
keys, recovery factors/shares, plaintext content, unprotected media, connector
secrets, wallet secrets, and broadly reusable capabilities. Sensitive byte
types should avoid accidental formatting, cloning, serialization, and core
dumps where the selected libraries/platform permit.

## Selection and release gates

Before production cryptography is claimed, the project must:

1. write ADRs selecting maintained libraries and exact suites for each purpose;
2. publish canonical encodings, domain separators, and positive/negative test
   vectors;
3. pass cross-implementation, malformed-input, downgrade, replay, nonce-reuse,
   rotation, recovery, and stale-backup tests;
4. measure supported platform secure-storage and lifecycle behavior;
5. document metadata and trust assumptions per mode;
6. commission independent protocol, implementation, and deployment review; and
7. remediate findings before enabling a production-security label.

See [the protocol](PROTOCOL.md), [threat model](THREAT_MODEL.md),
[architecture](ARCHITECTURE.md), and [security policy](../SECURITY.md).
