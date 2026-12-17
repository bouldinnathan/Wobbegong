# Wobbegong deterministic-CBOR profile v1

This profile closes the RFC 8949 choices used by Linux Secure Text v1.

## Recovery-authority offer (schema 33)

An already enrolled ordinary device requests recovery authority in a
separate ceremony. The canonical profile-9 offer is a nine-entry map with
the account root, device ID, SHA-256 of its complete schema-26 history, a
fresh X25519 recipient key and challenge, an exclusive expiry bucket, and a
signature. Its complete encoded maximum is 258 bytes. The account and
device identifiers restrict the offer to private exchange with the
recovery-capable device.

The recipient signs `wobbegong.secure-v1.recovery-authority-offer\0`
followed by a deterministic eight-entry CBOR map of fields 0 through 7.
The issuer verifies the signature against the active ordinary device in
the exact authenticated predecessor history. The expiry must be one to
three buckets after the current time at verification. Recipient keys
already registered for Olm or route prekeys on the account are refused.
Schema 19 remains the separate enrollment offer for ordinary recovery.

An approved successor extends that exact history by one schema-25
`SetRecoveryCapable(true)` transition for the named recipient. The history
decoder checks the distinct account recovery signature and the active
authorizing device's signature.

For manual private exchange, the authority grant file starts with eight
ASCII bytes `WBGRA001`, SHA-256 of the signed offer, and the 32-byte
X25519 HPKE encapsulation. The remaining bytes are ciphertext and a
16-byte tag. HPKE uses Base mode with X25519, HKDF-SHA-256, and AES-128-GCM.
The information string is `wobbegong.secure-v1.recovery-authority-grant-hpke\0`
and the associated data is the offer digest. The plaintext contains the
four-byte big-endian history length, exact successor history, author
signature, and 32-byte recovery seed. The author signs
`wobbegong.secure-v1.recovery-authority-grant-signature\0` followed by the
offer digest and SHA-256 of the successor history. The receiver checks the
seed against the authenticated account recovery public key before installing
it. No other private role or existing session is transferred.

## Signed, recipient-encrypted routes (schemas 9/32)

Package 1.8 preserves schema 9's existing seven-field shape, profile 1,
direction range 0..1, 1..8192-byte combined field and 8704-byte complete ceiling.
Structural decoding of historical synthetic bytes is not HPKE authentication.
The new composition places one schema-32 signed route payload inside field 6 as
`encapsulation[32] || ciphertext-with-tag`. The plaintext is at most 1024 bytes;
the cryptographic opener requires 49..1072 combined bytes before decryption.
Both maps have depth one, with 15 and 29 decoded items respectively. Embedded
schema-29 bytes are validated independently, not counted as nested CBOR items.
Unknown keys, duplicate/reordered keys, nonminimal/indefinite encodings, wrong
types, invalid lengths, unsupported profiles and trailing bytes fail closed.

Schema 32 is a fourteen-field map. Keys 2..5 bind the issuing root, device,
current manifest generation and hash. Keys 6..9 bind the intended receiving root,
device, generation and hash. Key 10 is the issuer's opaque return route handle;
11 is Standard lane 0; 12 is empty or one complete canonical schema-29 public
Olm prekey; 13 is the nonzero 64-byte Ed25519 device-authorization signature.
Devices, manifest hashes and route handle are nonzero. Both roots use the
existing identity-root parser. The authenticated issuer credential supplies the
route X25519 public key; the payload cannot substitute another key. One bundle
advertises one issuer device, not an arbitrary fanout or a carrier credential.

The issuer and recipient are distinct previously verified contact identities.
Both exact manifests and active devices must match the independently supplied
authenticated histories. The public evidence context does not create contact
trust, prove network freshness, authenticate a persisted pin or expose native
keys. An embedded prekey must independently verify under the same issuer device
and exact manifest, and remain valid at least through the route expiry.

Schema 9 direction 0 maps to existing `RouteDirection::Outbound` (internal tag 1),
and 1 to `Inbound` (internal tag 2). This tag describes the advertised route;
receiving the bundle does not invert it. Expiry is a nonzero Unix-millisecond
bucket with 1..300000 milliseconds remaining at both issuance and opening.
Caller-observed evidence time is not trusted time or a persistent rollback floor.

All domains below are literal ASCII followed by one NUL; concatenation adds no
length prefixes. `header` is canonical CBOR map head `0xa6` followed by exact
schema-9 fields 0..5. `unsigned-payload` is map head `0xad` followed by exact
schema-32 fields 0..12. The recipient-key identifier in outer field 2 is SHA256 of
`"wobbegong/route-bundle/recipient-key/v1" || NUL || recipient-root32 ||
recipient-device32 || recipient-generation-be64 || recipient-manifest-hash32 ||
recipient-route-public-key32`. It is linkable within that device/manifest scope;
it is not a discovery record, key or proof of recipient identity.

```text
signature-input = "wobbegong/route-bundle/authorization/v1" || NUL ||
                  header || unsigned-payload
info = "wobbegong/route-bundle/info/v1" || NUL ||
       be16(9) || be16(32) || be16(1) || be16(4) ||
       be16(0x0020) || be16(1) || be16(1) || header
AAD = "wobbegong/route-bundle/aad/v1" || NUL || header || encapsulation32
commitment = SHA256("wobbegong/route-bundle/commitment/v1" || NUL ||
                    header || complete-signed-schema32)
```

HPKE uses the existing Base X25519/HKDF-SHA256/AES128GCM suite, one fresh setup
and one seal. This follows [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html);
the domains and signed application binding above are Wobbegong-specific. Fresh
32-byte HPKE IKM is acquired fallibly from the OS before the pinned hpke 0.14
single-draw adapter runs. Failure returns no object, with no deterministic
fallback. Payload and signing-preimage buffers have zeroizing owners; this is
not proof of erasure of every caller/compiler/primitive copy. Nothing is logged.

HPKE success alone never authenticates the issuer. Verify the intended recipient,
the issuer's device signature and optional prekey before returning a route.
The signed commitment excludes HPKE randomness, so equivalent re-encryption
has the same commitment. Persisted selection must scope an epoch/conflict floor
to issuer root/device, recipient root/device and direction, reject lower epochs
and conflicting same-epoch commitments, and atomically retain an authenticated
higher epoch. Such persistence, native custody, privacy/direct-IP consent,
probing, transport selection and ordinary send admission are **not implemented
by this component**. Opening the same valid bundle twice is allowed here.
No recipient-compromise forward secrecy or independent protocol acceptance is
claimed. Route/identity/prekey data stays endpoint-only, with no discovery/log
publication or fallback to raw schema 9, schema 23 or plaintext.
There is no whole-bundle padding; ciphertext length can disclose whether a
bootstrap prekey is present. The outer recipient commitment, epoch, direction
and expiry also remain visible and are not anonymity guarantees.

The [exact vectors](vectors/route-bundle-v1.json) include a publicly synthetic
Ed25519 signature and exact context bytes. Other payload signatures and all HPKE
bytes there are structural fixtures, not authenticated contact or transport data.

## Encrypted file packages (schemas 14/30/31)

Package 1.7 preserves schema 14's seven-field shape, profile 1 and limits; its
structural parser does not authenticate a digest/MAC. This new composition
places those exact bytes and their operation bindings inside schema 31, then
encrypts that entire payload in schema 30. It does not redefine schema 14 as an
encrypted outer file. WBGF, schema 14 alone, path 23 and recovery objects are
rejected by the schema 30 opener with no fallback or implicit migration.

Schema 14 is at most 16,777,216 bytes with 1–256 complete canonical carrier
envelopes. Both bounds apply: 256 maximum-size envelopes plus framing do not
fit. Each envelope is validated independently at the existing class and
canonical rules, without interpreting its opaque ciphertext. Schema 31 is a
four-field map containing schema/profile, one byte string of exact schema 14
bytes, and 1–256 nonzero 32-byte operation IDs. IDs are strictly lexicographically
increasing and unique, with exactly one per envelope at the same index. A
decoder never sorts; the evidence encoder may sort input references before
forming a new bundle, preserving every sealed entry and its ID.

Schema 30 is a six-field map: schema 30, profile 8, nonzero random 16-byte handle,
nonzero expiry, nonzero 32-byte public HPKE encapsulation, and ciphertext with
its 16-byte tag. The complete outer maximum is 16,777,216; ciphertext is 17 through
16,777,141 bytes, and complete plaintext/schema 31 is at most 16,777,125 bytes.
These conservative ceilings reserve 75 bytes for the largest outer header and
16 for the tag. Nested schema 14 must also fit the smaller payload budget.
Container depth/item ceilings are 14:(2,271), 30:(1,13), 31:(2,265). Embedded bstr
objects receive their own independent validation; these counts exclude their
contents. Caller caps may narrow hard bounds, not increase them.

Profile 8 selects HPKE Base mode with X25519/HKDF-SHA256/AES128GCM
(KEM 0x0020/KDF 0x0001/AEAD 0x0001), with one fresh setup and one seal at sequence 0.
The manifest key uses the HPKE exporter, not the AEAD key. These operations
follow [RFC 9180 sections 5.2–5.3](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.2);
the following context/projection bytes are Wobbegong-specific.

All quoted domains below are ASCII followed by exactly one NUL. Concatenation
is literal, with no additional length prefixes. Integer suffixes are unsigned
big-endian at the specified widths. `info` is:

```text
"wobbegong/file-package/info/v1" || NUL ||
u16(30) || u16(31) || u16(14) || u16(8) || u16(1) ||
u16(0x0020) || u16(0x0001) || u16(0x0001) ||
recipient-device32 || recipient-route-prekey32 || route-epoch-u64 ||
direction-u8 || route-handle32 || lane-u8 || route-expiry-u64 || bundle-handle16
```

The route is an already verified/pinned caller context, not data learned from
this package. Direction uses existing Outbound=1/Inbound=2 values; only Standard
lane 0 exists. Outer and inner expiry must equal that route expiry, greater than the
trusted nonzero current bucket. The opener also derives the public key from
the supplied private key and requires an exact route-key match. This portable
evidence seam does not extract native keys or establish public contact trust.

AAD is `"wobbegong/file-package/aad/v1" || NUL || 0xa5 || fields0-through4`,
where fields are their exact validated schema 30 encoded key/value bytes,
including the encapsulation, without its original map head. The exporter
context is `"wobbegong/file-package/manifest-key/v1" || NUL || info`; request 32
bytes from `Context.Export`. No raw manifest key is serialized or handed to
a carrier. Derived key and decrypted-payload buffers have zeroizing ownership;
this is not proof that every primitive/compiler temporary is erased.

For this composition, schema 14 field 5 is SHA256 of
`"wobbegong/file-bundle/digest/v1" || NUL || 0xa5 || exact-fields0-through4`.
Field 6 is HMAC-SHA256(exported-key,
`"wobbegong/file-bundle/auth/v1" || NUL || 0xa6 || exact-fields0-through5`).
Each projection omits the original map head, changes only that head to the
stated fixed field count, and preserves the original canonical field bytes.
Verify digest, MAC, handle, expiry, operation count/order and each candidate's
route/lane/expiry/profile before exposing any sealed candidate. Schema 14's
historical synthetic digest/MAC vector remains structural-only, not valid
authentication for this new composition.

HPKE Base plus this MAC does **not** prove sender identity or membership,
prevent replay, prove trusted time, establish delivery or provide recipient-
compromise forward secrecy. A party knowing the recipient public key can make
a valid package; all candidates still require the normal signed/ratcheted,
atomic endpoint receive and replay checks. This API has no store or transport
effects. Opening the same valid package twice is allowed; applying a message
twice is not. No whole-package padding is added; aggregate length can reveal
count or size classes. Observe the [disclosure rules](observers.md).

Evidence sealing acquires 16 random handle bytes and 32 fresh HPKE IKM bytes
fallibly from the system RNG; errors yield no package. The pinned hpke 0.14
X25519 implementation consumes one 32-byte IKM draw. A private one-use adapter
zeroizes its seed after copying it; unexpected draw shape/reuse is a fixed
invariant panic, not a fallback RNG or a recoverable entropy-error claim.
Deterministic fill hooks exist only inside private tests, never in a public
production constructor. Native custody joining, safe physical I/O, public
bootstrap, independent cryptographic interoperability/review and product gates
remain separate and incomplete.

## Encoding

1. The root is one definite-length map.
2. Map keys are unsigned integers declared by the object's CDDL rule. They
   occur exactly once in increasing encoded-integer order. Unknown, duplicate,
   missing, or reordered keys are invalid.
3. Unsigned integers and every byte/text/array/map length use the shortest
   additional-information form. Negative integers are not permitted.
4. Byte strings, text strings, arrays, and maps use definite lengths. Text is
   UTF-8 and appears only in `dm-text-event-v1`.
5. Tags, floats, simple values, booleans, `null`, indefinite lengths, and
   trailing bytes are invalid.
6. Optional values are absent, never encoded as `null` or a language default.
   V1 rules currently use fixed maps and no generic extension points.
7. Canonical validation occurs before a signature, digest, replay claim,
   decryption attempt, or state mutation. Decode-and-re-encode normalization is
   not an acceptance path.

## Hard bounds

- Logical DM text: 8,192 UTF-8 bytes.
- One profile-2 owned-delete event: 1,024 complete bytes, one map level,
  19 CBOR items including the root map and its keys and values.
- Complete carrier envelope: 65,536 bytes.
- Carrier route handle: exactly 32 bytes and not all zero.
- Carrier envelope collection depth/items: 1/15, including the root map and
  its keys and values.
- Olm native prekey bundle: 16,384 bytes.
- MLS native key package: 16,384 bytes.
- Encrypted route bundle: 8,192 ciphertext bytes.
- One fragment: 60,000 sealed bytes; at most 256 fragments.
- One physical bundle: at most 256 complete carrier envelopes and 16 MiB.
- One device role credential: 282 bytes.
- One identity genesis: 427 bytes.
- One device transition v2: 484 bytes.
- One identity history v1: 131,072 bytes, at most 255 transitions, nesting
  depth 5, and 16,384 decoded items including map keys and container members.
- One device transition v3: 552 bytes, depth 3, and 43 decoded items.
- One identity history v2: 147,456 bytes (144 KiB), at most 255 transitions,
  depth 5, and 16,384 decoded items. This separate cap does not widen schema 18.
- One recovery offer: 512 bytes and one map level.
- One recovery selection: 1,152 bytes, 1 to 32 conversations, nesting depth
  2, and 45 decoded items.
- One recovery payload: 1,000,000 bytes, 1 to 96 live/tombstone items, at
  most 32 pinned contact histories, nesting depth 4, and 32,768 decoded items.
- One recovery transfer chunk: 65,423 complete canonical bytes. A ceremony
  has at most 16 chunks; each HPKE plaintext slice is at most 65,160 bytes and
  each AES-128-GCM ciphertext is 17 to 65,176 bytes.

Implementations accept the lower of their caller limit and these hard bounds.
They check declared lengths and checked arithmetic before allocation or
expensive work. Decompression is not part of v1.

## Public contact bootstrap (schemas 6 and 29)

Schema 6 retains its seven-entry/profile-4 shape and 512-byte ceiling, with
one map level and fifteen decoded items. Material is exactly 32 nonzero bytes;
the complete signature is nonzero. Its expiry is a positive unsigned bucket
and direction is exactly 0 (offer) or 1 (response). These meanings do not turn
an invite into membership, delivery, route, storage or bot authority.

The root signs this exact byte statement (all integers unsigned, big-endian):

```text
"wobbegong.secure-v1.expiring-contact-invite\0" ||
be16(6) || be16(4) || identity-root[32] || material[32] ||
be64(expiry-bucket) || direction[1]
```

Here `\0` denotes one zero octet. After canonical decoding, verification
requires the independently expected root, the full safety code explicitly
compared out of band, expected ceremony direction, nonzero caller-current
bucket strictly below expiry, and a valid strict Ed25519 root signature. A
parser never derives contact trust from its input. Time is caller-supplied,
not a signed trusted clock. The record has no persisted one-use/revocation
ledger, recipient binding or room membership; those are separate workflows.
Legacy `ContactInvite` material16–64 and its length-prefixed signature domain
remain unchanged and cannot stand in for schema 6. Neither signature is accepted
in the other domain; expiry/direction are not silently dropped.

Schema 29 is a ten-entry/profile-2 map, ceiling512, one map level and twenty-one
decoded items. Keys2–9 are recipient root, nonzero device, positive manifest
generation, nonzero manifest hash, nonzero public Olm identity key, nonzero
public one-time key, positive expiry and nonzero device signature. It is not
schema7 and contains no native account pickle/private key. No opaque Olm native
encoding is translated or reinterpreted by this allocation.

Schema29 preserves the existing explicit-prekey authorization statement:

```text
"wobbegong.secure-v1.olm-one-time-prekey-authorization\0" ||
recipient-root[32] || recipient-device[32] || be64(manifest-generation) ||
manifest-hash[32] || olm-identity-key[32] || one-time-key[32] || be64(expiry)
```

This statement predates schema29 and does not newly append schema/profile
integers. The decoder fixes schema29/profile2 and permits no fallback or
negotiation; future incompatible profiles need separate signing domains.
Authentication requires an explicitly verified contact and canonical complete
schema26 history, exact current manifest/device/Olm-key bindings, active device,
unexpired key and valid existing authorization signature. This does not prove
the history is fresh relative to a separately persisted pin; that consistency
check and first-use/private-key consumption remain endpoint responsibilities.

Both records must stay inside endpoint/path encryption when transported, except
for an explicit private out-of-band contact ceremony. Do not put public roots,
material, prekeys or signatures in discovery records/logs. Test wrappers are
not registered product bootstrap envelopes. Parsing, test vectors and native
issuance do not constitute qualified review or production authorization.

## Identity-history constraints

Schema IDs 4 (`device-credential-v1`) and 5 (`device-transition-v1`) retain
their exact allocated CDDL meanings but have lifecycle
`withdrawn-preproduction`. A decoder must reject them when a current device
role credential or transition is required; it must never reinterpret their
fields as schema 15 or 17.

In `device-role-credential-v1` (schema 15), the device identifier and all five
role keys are nonzero. The authorization Ed25519, Olm Curve25519, Olm Ed25519,
MLS Ed25519, and route-prekey X25519 public keys are pairwise distinct. The
credential proof is verified with the authorization key over the registered
schema-15 signing projection before the credential can affect identity state.

`identity-genesis-v1` (schema 16) has generation exactly 1. Its identity root
and recovery authority are separate Ed25519 keys; both are distinct from every
device role key. The nested schema-15 credential proof and the identity-root
signature over the registered genesis signing projection must both verify.

For `device-transition-v2` (schema 17), the successor generation is exactly
the predecessor generation plus one without overflow. The identity root,
predecessor manifest hash, and authorizing device must match the state produced
by the preceding object. The predecessor hash and authorizing device are
nonzero. The authorizing device must be active and recovery-capable, and the
recovery-authority signature over the registered schema-17 signing projection
must verify before applying the action. Enroll uses action 1 and one complete
schema-15 credential; revoke uses action 2 and one nonzero device identifier;
set-recovery uses action 3, one nonzero device identifier, and the integer 0 or
1. No other action map shape or value is valid.

`identity-history-v1` (schema 18) contains the genesis followed by zero to 255
schema-17 transitions in exact generation order. A decoder replays the whole
chain from generation 1, rejecting a missing, extra, reordered, forked,
rolled-back, or policy-invalid transition. The resulting generation and
manifest hash must exactly equal keys 4 and 5; they are derived checks, not a
shortcut around replay. The hard byte, depth, item, and transition limits are
checked before signature verification or replay work. This portable public
authentication chain is not a repository snapshot or private-key backup.

### Device-bound history: schemas 25/26 and profile 6

Schema 25 `device-transition-v3` uses profile 6
`ed25519-device-and-recovery-v1`. Its unsigned fields and action shapes match
schema 17, but field 8 is a new domain-separated recovery proof and field 9 is
the actual author's separate device-authorization proof. The exact next
generation, identity root, predecessor hash and active recovery-capable author
are checked against an already device-bound predecessor. Both proofs must
verify before applying the unchanged enrollment/revocation/recovery policy.
The author verification key comes from that predecessor, never from a proposed
enrollment. Zero identifiers/hashes and invalid credential/role separation
remain forbidden. Rejecting a transition has no state effects.

Schema 26 `identity-history-v2` uses profile 6 and contains exactly one nested
schema-16/profile-4 genesis and zero to 255 schema-25/profile-6 transitions.
Every transition is replayed in order; current generation/hash are derived
checks, not authority. No schema-17 transition, schema-18 history, mixed-profile
history, bare non-genesis manifest, matching state hash or unversioned cache
can substitute for this replay. Existing schemas 1–24/profiles 1–5 keep their
exact meanings. Parsers must not normalize or retag older signed bytes.

`DeviceBoundManifestV1` bootstraps only from exact reconstructed generation-one
state (one active recovery-capable genesis credential, no predecessor), then
advances only through verified v3 transitions. This typed provenance proves
the supplied chain, **not freshness or migration consent**. The old root
signature authenticates genesis, not adoption of profile 6. An established
identity's pinned tip must not be discarded to restart from genuine genesis.
There is no implicit migration/cutover path in this foundation. Integration
with endpoint restoration, recovery payloads, pinned histories and persistence
still needs explicit versioned trust and anti-rollback handling; schema 22
continues to embed legacy schema-18 histories.

Define `U16BE` as a two-byte unsigned big-endian value and `v3-fields` as:

```text
identity-root || U64BE(successor-generation) || predecessor-manifest-hash ||
authorizing-device || action-projection
```

The action projection is exactly the fixed-width enroll/revoke/set-recovery
projection defined below for schema 17. The explicit wire predecessor
generation must equal successor minus one; it is not an independent core
field. The recovery key signs:

```text
ASCII("wobbegong.secure-v1.device-transition-v3.recovery") || 00 ||
U16BE(25) || U16BE(6) || v3-fields
```

Then the current author's device-authorization key signs:

```text
ASCII("wobbegong.secure-v1.device-transition-v3.author") || 00 ||
U16BE(25) || U16BE(6) || v3-fields || recovery-signature
```

Both use strict Ed25519 with no prehash. Neither projection includes the author
signature; the recovery projection includes neither signature. Signing in the
opposite order, swapping proofs or reusing a schema-17 proof fails. These
public projection helpers do not hold keys or grant signing permission.

The [author-attribution finding](../../security-review/RECOVERY_AUTHOR_ATTRIBUTION.md)
remains unresolved in legacy callers; this separate foundation does not
upgrade their security or open any production gate.

### Identity signature and manifest projections

The identity schemas use the existing Secure Text v1 raw, domain-separated
projections below. They do not sign a CBOR map with its signature member
removed. `ASCII(x)` is the listed US-ASCII octets with no length prefix;
`U64BE` and `U32BE` are fixed-width unsigned big-endian integers; `B1` is one
octet; and `||` is concatenation. Ed25519 is used without a prehash or context,
and verification rejects a signature unless every projected octet is exact.

Define these public-field projections:

```text
credential-fields =
  device-id || authorization-ed25519 || olm-curve25519 || olm-ed25519 ||
  mls-ed25519 || route-prekey-x25519

credential-record = credential-fields || proof-of-possession
```

The schema-15 proof of possession is the device-authorization Ed25519
signature over:

```text
ASCII("wobbegong.secure-v1.device-credential") || 00 || credential-fields
```

The schema-16 genesis signature is the identity-root Ed25519 signature over:

```text
ASCII("wobbegong.secure-v1.identity-genesis") || 00 ||
recovery-authority || credential-record || 01
```

The final `01` is the fixed generation-one octet. The identity-root public key
is selected as the verifier and is not repeated in this projection.

For schema 17, define the action projection as exactly one of:

```text
enroll       = 01 || credential-record
revoke       = 02 || target-device-id
set-recovery = 03 || target-device-id || B1(recovery-capable)
```

`recovery-capable` is exactly `00` or `01`. The schema-17 recovery-authority
signature is over:

```text
ASCII("wobbegong.secure-v1.device-transition") || 00 || identity-root ||
U64BE(successor-generation) || predecessor-manifest-hash ||
authorizing-device-id || action
```

The explicit predecessor generation is authenticated by requiring it to equal
the retained manifest generation and by requiring the signed successor to be
exactly one greater without overflow. Schema/profile IDs are fixed by the
enclosing decoder and are not additional fields in these existing identity-core
signing projections.

The schema-18 current-manifest hash is SHA-256 over this exact projection:

```text
ASCII("wobbegong.secure-v1.device-manifest") || 00 ||
U64BE(generation) || predecessor || identity-root || recovery-authority ||
genesis-device-id || genesis-signature || U32BE(device-count) || records

predecessor = 00                                  ; genesis only
            / 01 || predecessor-manifest-hash    ; later generations

record  = device-id || credential-record ||
          B1(recovery-capable) || B1(revoked)
records = each record in ascending unsigned lexicographic device-id order
```

Both record flags are exactly `00` or `01`. The `device-id` before
`credential-record` is intentionally present even though the credential record
begins with the same identifier; this preserves the existing authenticated
manifest projection. `device-count` is bounded by the identity policy before
conversion to `U32BE`. The independent Python structural oracle does not
verify these Ed25519 signatures or recompute this SHA-256 value; the Rust
decoder does both by replaying through `wobbegong-secure-identity`.

## Recovery ceremony and canonical bindings

Recovery schemas 19 through 22 use wire profile 5, RFC 9180 HPKE Base mode
with X25519/HKDF-SHA-256/AES-128-GCM in the recovery domain. Reusing the same
algorithm suite as path profile 1 does not make the profiles interchangeable.
An implementation rejects either profile in the other's object or transcript.

The ceremony is target-first and account-unbound:

1. A new, otherwise empty installation generates fresh device-role keys, a
   one-use HPKE recipient key, and a 256-bit challenge. Before displaying its
   QR offer it atomically retains the pending private material and exact offer
   claim in its encrypted store.
2. An unlocked recovery-capable source scans that offer, lets the user select
   an account and retained conversations/range, constructs one exact-next
   enrollment transition, and signs the complete recovery payload transcript.
3. The target authenticates the complete successor identity history from its
   signed genesis, derives the source prefix by removing exactly the final
   enrollment transition, verifies the active recovery-capable source device,
   reassembles every HPKE chunk, and verifies the source signature. Product
   installation additionally requires a user-visible account confirmation.

The QR offer intentionally does not assert an identity root or current
manifest that a brand-new target cannot yet know. Cross-account substitution
is prevented by the source signature, the recovery-authority-signed final
enrollment transition, the offer claim, and the target confirmation step.
Failure to complete that round trip does not enroll or install anything.

The 32-byte target-store commitment is:

```text
SHA-256(ASCII("wobbegong.secure-v1.recovery-target-store") || 00 ||
        writer-epoch-opaque-16 || recipient-public-key || challenge)
```

`writer-epoch-opaque-16` is the repository `WriterEpoch`'s exact 16 octets in
stored byte order, with no integer conversion, length prefix, or CBOR wrapper.
It remains inside the encrypted repository and is never itself a wire field.
A different installation therefore cannot consume the offer in compliant
software. This does not stop malicious software that copied the private key or
a complete authorized store; copied/rolled-back stores are separately fenced
by the authenticated store anchor. The synthetic offer vector publishes its
test-only writer-epoch octets and complete commitment preimage so independent
implementations can reproduce the field without treating that fixture as a
production store value.

The pending device signs this exact offer projection:

```text
ASCII("wobbegong.secure-v1.recovery-offer") || 00 ||
U16BE(19) || U16BE(5) || canonical-device-role-credential-v1 ||
recipient-public-key || challenge || target-store-commitment || U64BE(expiry)
```

The recovery claim is:

```text
SHA-256(ASCII("wobbegong.secure-v1.recovery-claim") || 00 ||
        canonical-recovery-offer-v1)
```

Conversation identifiers in schema 20 are nonzero, sorted by unsigned
lexicographic byte order, and unique. Its inclusive first/last values are
source-local retained-receipt buckets, not sender-signed timestamps or a claim
of synchronized wall-clock time. Every payload item must name a selected
conversation and fall inside that range. Target handles are unique across the
complete payload. One global event-identifier set contains every live event
identifier plus every tombstone target-event and delete-event identifier; no
value may repeat or collide across those roles. A source derives the selection
from one authenticated repository snapshot; caller-supplied partial lists are
not acceptable production evidence.

Schema 22 carries the complete canonical successor identity history. Its final
and only trailing transition must enroll the offer's exact credential. The
prefix before that transition must replay to the source manifest; the named
authorizing device must be active and recovery-capable there; the successor
must be exactly the next generation; and the new target is active but not
recovery-capable. A history already at the 255-transition ceiling fails closed
instead of truncating or replacing its genesis.

Pinned contact histories are complete canonical schema-18 byte strings,
sorted by their current identity-root bytes, unique, and distinct from the
recovering account. They let the target reconstruct the author-generation
manifest and reverify recovered remote-authored DM signatures. They are exact
source-signed contact pins, not a global directory or transparency proof. An
item whose author cannot be authenticated by either the recovering history or
one included pinned contact history is rejected during payload decoding. A
live item's nested bytes must first be one exact canonical schema-10 DM whose
event and conversation identifiers match the outer recovery fields; endpoint
processing then verifies its author-device signature at the recorded manifest
generation.

Define `items-array` and `contact-histories-array` as the exact canonical CBOR
array encodings appearing at payload keys 7 and 6. The active source device
signs:

```text
ASCII("wobbegong.secure-v1.recovery-payload-authorization") || 00 ||
U16BE(22) || U16BE(5) || recovery-claim ||
SHA-256(canonical-recovery-selection-v1) ||
SHA-256(canonical-successor-identity-history-v1) ||
SHA-256(contact-histories-array) || source-authorizing-device ||
SHA-256(items-array)
```

All identities, selections, conversations, event identifiers, timestamps,
capabilities, histories, and this signature stay inside recovery HPKE. A live
item includes an owned deletion capability only when the recovering account
authored that object. Current tombstones accompany the selected range; their
owned capabilities follow the same rule. No Olm session, skipped key, MLS
epoch state, nonce, counter, operation identifier, replay window, or writer
epoch is a recovery-payload field.

Canonical payload bytes are split deterministically at byte offsets
`index * 65160`, with chunk count equal to the ceiling of payload length divided
by 65,160. Each non-final slice is exactly 65,160 bytes. Every slice is sealed
with a fresh HPKE encapsulation to the one-use recipient key. Reusing that
recipient for the bounded chunks of one claim is one transcript; using it for
another claim is forbidden. Missing, duplicate, reordered, mixed-claim,
mixed-digest, or inconsistent length/count chunks fail before installation.

For chunk fields in key order from claim through expiry, define:

```text
chunk-binding = recovery-claim || U32BE(index) || U32BE(count) ||
                U32BE(complete-payload-length) || complete-payload-digest ||
                recipient-public-key || challenge || target-store-commitment ||
                U64BE(expiry)
```

HPKE `info` is:

```text
ASCII("wobbegong.secure-v1.recovery-hpke-info") || 00 ||
U16BE(21) || U16BE(5) || U16BE(0x0020) || U16BE(0x0001) || U16BE(0x0001) ||
01 || chunk-binding
```

The three four-hex-digit values are the IANA KEM, KDF, and AEAD identifiers;
`01` is the fixed source-to-target direction. HPKE AAD is:

```text
ASCII("wobbegong.secure-v1.recovery-hpke-aad") || 00 ||
U16BE(21) || U16BE(5) || chunk-binding
```

First use requires an unexpired explicit caller-supplied current bucket.
After a successful pre-expiry commit, exact reconciliation by retained claim
and digest remains available after expiry without new randomness, signing, or
the erased recipient private key. A different transcript under the same claim
fails closed.

## Device-bound recovery schemas 27/28 and profile 7

This additive version leaves schemas 1–26 and profiles 1–6 unchanged.
Schema 27 has the same nine outer keys as schema 22, but keys 4 and 6 contain
only exact schema-26/profile-6 successor/contact history byte strings, bounded
at 147,456 bytes each. Both authority signatures in every history transition
must verify. The final transition must enroll the exact offered credential,
be authorized by the payload's source device and leave the target active but
not recovery-capable. The payload source signature separately verifies against
that device in the authenticated predecessor history. A parsed nested DM is
not authenticated until the endpoint verifies its signature at the stated
author-history generation. Existing selection, contact ordering, item uniqueness,
capability direction and completeness rules still apply.

An account-only transfer uses an empty byte string at key 3 and empty arrays
at keys 6 and 7. The same signed offer, successor history, source authorization,
HPKE binding and one-use challenge apply. For a history transfer, key 3 contains
a canonical schema-20 selection and key 7 still requires at least one item.

The source payload statement is exactly:

```text
ASCII("wobbegong.secure-v1.recovery-v2.payload-authorization") || 00 ||
U16BE(27) || U16BE(7) || U16BE(26) || U16BE(6) || recovery-claim ||
SHA-256(key-3-bytes) ||
SHA-256(canonical-successor-identity-history-v2) ||
SHA-256(contact-histories-array) || source-authorizing-device ||
SHA-256(items-array)
```

Schema 28 repeats the same thirteen fields as schema 21, with ID 28 and profile
7. It contains a deterministic slice of a schema-27 payload: offsets are
`index * 65159`, each non-final slice has exactly 65,159 bytes, and count is
the ceiling of complete length divided by 65,159. Ciphertext/tag length is
17–65,175 bytes. The complete canonical chunk ceiling remains 65,423 bytes;
the complete payload ceiling remains 1,000,000 bytes and count at most sixteen.
Use the unchanged fixed-width `chunk-binding` projection defined above.

```text
recovery-v2-versions = U16BE(28) || U16BE(7) || U16BE(27) || U16BE(7) ||
                       U16BE(26) || U16BE(6)

HPKE info = ASCII("wobbegong.secure-v1.recovery-v2.hpke-info") || 00 ||
            recovery-v2-versions || U16BE(0x0020) || U16BE(0x0001) ||
            U16BE(0x0001) || 01 || chunk-binding

HPKE AAD = ASCII("wobbegong.secure-v1.recovery-v2.hpke-aad") || 00 ||
           recovery-v2-versions || chunk-binding
```

The unchanged signed offer 19 and selection 20 are history-independent inputs.
Their profile-5 fields do not select a payload decoder or permit downgrade.
The explicitly selected v2 workflow requires 27/28 and never retries 21/22 or
legacy history after failure. Target installation additionally requires an
out-of-band verified account root equal to the authenticated payload root.
Transferred contacts inherit this verified account's source-signed trust
snapshot, not newly completed independent contact ceremonies or freshness proof.

The endpoint evidence engine uses a separate local retained-set frame:
`WBGRS002 || U8(count) || repeated(U32BE(chunk_length) || canonical_chunk)`.
Its storage AEAD AAD is
`ASCII("wobbegong.secure-v1.recovery-v2.transfer-set") || 00 ||
recovery-v2-versions || claim`. The whole frame digest identifies an exact
retry; it is not compatible with `WBGRS001`. Import consumes the same one-use
offer claim across versions, so choosing v2 cannot reset a consumed old claim.

The separately sealed target-role format is `WBGKEY03`, with the unchanged
role-field layout of `WBGKEY02` but a new installation-signature statement:
`ASCII("wobbegong.secure-v1.recovery-v2.install-authorization") || 00 ||
recovery-v2-versions || claim || transfer-set-digest || identity-root ||
U64BE(generation) || manifest-hash || target-device`. Source root/recovery private
keys are not transferred. This target format is not first-device `WBGFDV01`
and cannot be unlocked through that decoder. Recovered-device private-role
unlock, native acceptance, migration and qualified review remain separate work.

## DM signature and authorization binding

Schema 10 retains the nine-field `dm-text-event-v1` map. The endpoint evidence
codec supports profile 2 only; the registered group profile is not an alternate
DM decoder. Keys 2 through 5 are the event, author identity, author device and
conversation identifiers, each exactly 32 bytes. Key 6 is a nonzero unsigned
64-bit manifest generation. Key 7 contains 1 through 8,192 UTF-8 bytes, counted
as bytes without Unicode normalization. Key 8 is the nonzero 64-byte device
authorization signature. The complete object is at most 8,704 bytes, with one
map level and 19 CBOR items including the root, keys and values. Caller limits
may narrow these bounds but cannot increase or disable them.

The existing profile-2 device-authorization statement is exactly:

```text
ASCII("wobbegong.secure-v1.dm-text-authorization") || 00 ||
canonical-CBOR-map(schema-10 keys 0..7, eight entries, signature key omitted)
```

The map starts with `0xa8`; its first two key/value pairs are `0:10` and `1:2`.
All remaining fields retain their event values and the canonical encoding above.
The signature is omitted, not replaced with zero bytes. There is no additional
length prefix or terminator. This documents the existing
`dm_text_authorization_statement` and `encode_dm_fields` implementation; it does
not change historical vectors or allocate a new schema/profile.

The decoder checks complete-input bounds before parsing and borrows the text
only after its byte length is bounded. Invalid UTF-8, zero generation/signature,
wrong fixed widths, unsupported schema/profile, malformed/noncanonical maps and
trailing bytes are rejected. Parsing an identity-root point is not authenticating
that identity; a nonzero signature can still be forged. Do not impose a new
nonzero rule on the other identifiers through this clarification.

Signature verification against authenticated device history, current authorization,
conversation/session binding, replay handling and atomic receive effects remain
endpoint responsibilities. DM plaintext is visible only within the authorized
endpoint boundary and must not be submitted directly to a carrier. Olm native
bytes remain opaque inside schema 24, followed by the schema-23 path wrapper and
the single `Standard` carrier lane. The test-only raw `logical-dm` representation
is not schema-10 ingress, migration or a signing alternative.

## Owned-delete signature and authorization binding

Schema 12 retains its existing nine-field shape. The endpoint evidence codec
supports profile 2 only; profile 3 remains group-gated. Generation, capability
commitment, and signature must be nonzero, matching the existing endpoint
constructor. Other b32 identifiers retain their shape semantics; parsing the
identity-root point is not identity verification. The complete map is bounded
before parsing and fixed byte lengths are checked before copying. Decoding is
borrowed, nonrecursive, canonical-only, and has no normalization path.

Its existing device-authorization statement is the raw fixed-width projection:

```text
ASCII("wobbegong.secure-v1.delete-owned-authorization") || 00 ||
delete-event-id || target-event-id || author-identity-root ||
requesting-device-id || U64BE(author-manifest-generation) ||
delete-owned-content-capability-commitment
```

Each identifier and the commitment occupy exactly 32 bytes. This is **not**
the CBOR encoding with a removed or zeroed signature field. The signature is
not included in the projection. Schema/profile are fixed by the containing
decoder, not additional octets in this preserved signing statement. The
dedicated domain separates it from ACK, DM, and recovery statements.

A canonical event is not deletion authority or an erasure receipt. Applying it
still requires an authenticated target DM, matching target author/event,
current manifest generation, active requesting-device authorization, the
account's pinned capability commitment, signature verification, replay checks,
and one atomic repository mutation. Rejected input must not consume a replay
claim or change live content, object keys, catalog, or tombstones. Cooperative
owned deletion cannot force a remote recipient to erase an independent copy.
Legacy test-only logical-delete binary framing is not a schema-12 ingress or
migration format. No production receive, deletion, or durability gate opens.

## ACK and path/Olm frame bindings

Schema 11 retains its existing eight-field shape. The endpoint implementation
supports profile 2; profile 3 remains group-gated. Generation is nonzero and a
zero signature is rejected by the endpoint constructor. B32 fields retain their
existing shape semantics; point parsing is not identity verification. There is
no conversation field: applying an ACK requires a retained target operation,
its conversation and recipient-device membership snapshot, authorized device
history, and replay/atomicity checks. A carrier receipt cannot supply these.

The profile-2 ACK signing statement is:

```text
ASCII("wobbegong.secure-v1.device-ack-authorization") || 00 ||
canonical-CBOR-map(schema-11 keys 0..6, seven entries, signature key omitted)
```

Schema 23 `path-hpke-frame-v1` is exactly `{0: 23, 1: combined-bytes}`.
Its immutable meaning fixes HPKE profile 1; key 1 is not a profile selector.
`combined-bytes` is the 32-byte X25519 encapsulation followed by 17–65,439
ciphertext bytes including the 16-byte AES-GCM tag. The complete frame is at
most 65,478 bytes, depth one, five CBOR items. Key validity and HPKE authenticity
are checked by the endpoint, not by splitting the fixed-width field.

Schema 24 `olm-message-frame-v1` is exactly
`{0: 24, 1: 2, 2: message-type, 3: native-bytes}`. Type 0 means a prekey message
and type 1 a normal message; other types/profiles fail closed. Native bytes are
opaque, unchanged, and 1–65,411 bytes. A complete frame is at most 65,423 bytes,
depth one, nine CBOR items. The selected Olm library validates native bytes
only after the enclosing canonical frame passes. They are not CBOR-translated.

One path plaintext is nonempty and at most 65,423 bytes. This admits either a
schema-24 Olm frame or a schema-21 recovery chunk, without exposing a semantic
lane. At the maximum, schema-23 framing plus encapsulation/tag adds 55 bytes:
65,423 + 55 = 65,478 bytes. The existing canonical carrier encoder verifies
that this fits 65,536 bytes even at the maximum expiry encoding. Schema 21's
limits and meaning are unchanged.

For schema 23, all integers below are unsigned big-endian with the named width:

```text
info = ASCII("wobbegong.secure-v1.route-info") || 00 ||
       be16(23) || be16(profile=1) || be16(KEM=0x0020) ||
       be16(KDF=1) || be16(AEAD=1) || recipient-prekey[32] ||
       be64(route-epoch) || direction[u8] || be64(expiry)
AAD  = ASCII("wobbegong.secure-v1.route-aad") || 00 ||
       be16(23) || be16(profile=1) || be16(carrier-schema=1) ||
       operation-id[32] || route-handle[32] || lane[u8=0] || be64(expiry)
```

The selected carrier profile must also be 1. Canonical carrier schema/lane and
padding validation fixes the remaining visible structure. Operation ID and
route context must come from the exact scoped delivery/retained-route binding;
they cannot be inferred from the ciphertext. A full incoming delivery binding
and atomic receive transaction are not implemented by the frame codec.
The existing direction tags are `Outbound=1` and `Inbound=2`. A recipient must
use the exact sender-bound tag, not flip it because the operation is locally
being received; such a change is an authenticated-context mismatch.

These newly registered frames reject the former evidence-local binary length
prefixes. The evidence sender now emits schemas 23/24; the default test-only
endpoint model still has legacy synthetic encodings and is not a wire producer.
Old retained evidence bytes are not rewritten, normalized, or treated as new
frames. Product migration, independent interoperability, cryptographic review,
and production sending remain separate, closed gates.

## Carrier-envelope canonical padding

`carrier-envelope-v1` is map schema ID 1. The encoder writes keys 0 through 6
and selects the smallest target in `1024, 4096, 16384, 65536` that can contain
the map. Key 6 is one definite-length byte string filled with zero octets so
the complete encoded map is exactly the selected target.

The padding length `p` is the unique value satisfying:

```text
encoded_prefix_bytes + encoded_bstr_head_bytes(p) + p = target_bytes
```

An envelope in a larger class when a smaller class can represent the same
fields is noncanonical. Nonzero padding, concatenated CBOR, or bytes after the
padding string are invalid. Padding hides exact length only within its class;
it does not hide class, timing, IP addresses, expiry bucket, the presence of
the undifferentiated `Standard` lane, or access pattern. Any future lane split
requires a new wire profile and metadata review.

## Domain and native encodings

The schema ID and selected wire-profile ID are bound into the applicable
signature, Olm/MLS logical input, or HPKE `info`/AAD. Canonical bytes from one
schema cannot be reinterpreted in another domain.

Opaque `olm-native`, `mls-native`, and sealed-ciphertext fields retain the exact
bytes produced by their selected libraries. This profile constrains only their
outer byte-string length; it neither canonicalizes nor translates their inner
protocol representation.
