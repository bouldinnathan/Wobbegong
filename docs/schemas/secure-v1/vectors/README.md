# Secure Text v1 synthetic vectors

These vectors use synthetic repeated octets, short synthetic content, and
deterministic test-only Ed25519 public keys/signatures for identity schemas
15–18 and recovery schemas 19–22. They contain no production key, identity, route, contact, message,
capability, or private recovery material. The deterministic signing seeds are
test fixtures only and are never a product identity constructor or permit.

The separate `bootstrap-positive-v1.txt` and `bootstrap-negative-v1.txt` cover
schemas6/29. Their deterministic root/authorization signing fixtures use public
test seeds (hex31/32 repeated32), produced with Python cryptography50.0.1. Rust
checks exact encodings and signature projections. The prekey vector's manifest,
device and Olm fields are synthetic: a mathematical signature is not a valid
history, verified contact or native session. The independent Python bootstrap
oracle checks canonical structure only; it does not verify signatures or keys.

The separate [file positives](file-positive-v1.txt) and
[file negatives](file-negative-v1.txt) cover schemas14/30/31. They are exact
structural vectors only: repeated digest/MAC/encapsulation/ciphertext fields
are not cryptographic known answers. The independent Python file oracle checks
their complete expansion and canonical bounds; Rust tests exercise real HPKE
round trips, context mutations and authenticated malformed payloads separately.
Neither is qualified cryptographic interoperability or production acceptance.

The exact-byte segment notation used by `positive-v1.txt` is:

```text
HEX(x)       the octets represented by lowercase hexadecimal x
REPEAT(x,n)  octet x repeated exactly decimal n times
REF(id)      the complete exact expansion of the earlier named vector id
```

Concatenating a vector's segments in order produces its complete canonical
CBOR. `carrier-envelope-v1.txt` additionally fixes field offsets and the
registered padding calculation; the Rust adversarial test
`published_carrier_vector_is_exact_and_round_trips` checks that vector.

The identity vectors additionally publish `signature_preimage` for schemas
15–17 and `manifest_preimage` plus `current_manifest_hash` for schema 18. These
are exact public-field projections defined by the canonical profile. The Rust
identity-wire test reconstructs the deterministic fixture, compares every
published byte, verifies each Ed25519 signature, recomputes the manifest hash,
and replays the full three-transition history. The dependency-free Python
oracle independently expands and checks CBOR structure and bounds only; it
does not verify Ed25519 or SHA-256.

The recovery vectors publish one target-first account-unbound offer, its exact
pending-device signing projection and SHA-256 claim; the test-only 16-byte
writer epoch, exact target-store commitment preimage, and derived commitment;
one sorted selection; one source-signed payload containing a successor identity
history, a pinned contact history, a cryptographically valid canonical schema-10
DM, and a tombstone; and bounded synthetic transfer chunks. They additionally
publish the payload signing projection and each chunk's HPKE `info`/AAD.
Transfer ciphertext and encapsulated keys are deterministic synthetic codec
fixtures, not HPKE known-answer output. Rust verifies the offer and payload
Ed25519 signatures, the DM signature against its authenticated history, and all
embedded identity histories. The Python oracle independently checks canonical
CBOR and registered relationships and reproduces the public target-store digest;
it does not authenticate signatures or HPKE. Neither fixture is a production
recovery credential, writer epoch, or enable path.

Schema-21 vectors represent independently carried chunks. Canonical payload
bytes are split at the registered 65,160-byte boundary, and exact retries reuse
the stored chunk bytes. A complete HPKE interoperability vector and a second
cryptographic implementation remain promotion gates even when these container
vectors pass.

`negative-v1.txt` defines mutations over accepted vectors. A decoder must
return the named bounded category without normalizing or exposing field data.

Schema IDs 4 and 5 retain their original exact bytes only as withdrawn negative
vectors. They are not accepted migration inputs and are never reinterpreted as
schemas 15 or 17.

These are foundation vectors. A second cryptographic implementation,
cross-language known-answer/interoperability execution, and independent review
remain open promotion gates.

Separate [`device-bound-positive-v1.txt`](device-bound-positive-v1.txt) and
[`device-bound-negative-v1.txt`](device-bound-negative-v1.txt) cover schemas
25/26 without modifying older vector bytes. The positive file fixes signed
genesis-only/full histories and enroll/grant/revoke transitions, including the
enrollment recovery/author preimages. All keys are reproducible disposable
fixtures. Rust compares exact bytes, authenticates proofs and replays the
chain; the separate Python oracle checks structure only. Negative records have
concrete encoded bytes, not prose-only mutation instructions. These vectors
do not upgrade a legacy history, authorize resetting a pinned account or close
the existing endpoint/recovery author-attribution finding.

Schema-11 ACK, schema-12 owned-delete, and schemas 23/24 path/Olm frame vectors
are structural fixtures.
Their repeated signatures, encapsulations and opaque native/ciphertext bytes
are not cryptographic known-answer output. Rust separately exercises ACK
signing, deletion signing/context preservation and rejected field substitutions,
authenticated path-context rejection and native Olm decryption. The delete
vector's `signature_preimage` publishes the existing raw projection, not a
CBOR signing map; its repeated signature remains unauthenticated. The
Python endpoint oracle checks the published containers and negative forms
without verifying signatures, HPKE, or native Olm bytes.

Separate [`device-bound-recovery-positive-v1.txt`](device-bound-recovery-positive-v1.txt)
and [`device-bound-recovery-negative-v1.txt`](device-bound-recovery-negative-v1.txt)
cover payload schema 27 and chunk schema 28/profile 7. Offer 19 and selection 20
remain byte-identical, history-independent inputs, not profile negotiation.
The payload embeds only schema-26/profile-6 histories and publishes the exact
new source-signature projection and payload digest. Chunk plaintext is split
at **65,159 bytes**, preserving the existing complete 65,423-byte inner-frame
ceiling despite the wider schema ID. New HPKE info/AAD are fixed byte-for-byte.

The Rust tests authenticate these offer/history/payload proofs and compare all
published bytes and transcripts. The nested DM signature and transfer ciphertext
in this new vector set are shape fixtures: actual DM authentication and HPKE
reassembly run separately in the first-device recovery endpoint tests. The
bounded Python oracle checks structure, declared limits, relationships and the
published payload SHA-256; it does not verify signatures or HPKE. Neither old
histories/chunks nor old signing/HPKE domains are accepted by the new decoder.
These additive fixtures do not close independent-review, native recovery,
recovered-target unlock or production gates.
