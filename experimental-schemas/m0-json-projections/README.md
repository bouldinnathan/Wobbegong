# Experimental M0 JSON projections

This directory contains quarantined JSON Schema Draft 2020-12 projections of
six concrete Rust models used by the current M0 state-machine fixtures. They
exist only to exercise a possible language-independent semantic model on the
Linux desktop path.

These files are **not** Wobbegong wire formats, storage formats, canonical
encodings, signature or hash preimages, API contracts, stable schemas, or
generator inputs. JSON object order, array order, whitespace, number handling,
and serialization bytes have no protocol meaning here. The existing Rust
canonical helpers and private journal codecs are not replaced or specified by
these projections. A JSON instance passing one of these schemas does not prove
that a Rust state machine would admit it, that an authentication hook would
accept it, or that any service occurred.

The bundle is deliberately outside `schemas/` and
`schemas/registry.v1.json`. Its presence does not change any catalog status or
satisfy a Section-19 product-schema requirement. Promotion requires the full
publication gates in `docs/SCHEMA_CATALOG.md` and acceptance of the governing
schema/canonicalization decision; these projections have no compatibility or
stability promise and may be deleted or changed incompatibly.

## Included projections

| Projection | Current Rust evidence | Important limit |
| --- | --- | --- |
| `RelayOffer` | `crates/relay-pool/src/lib.rs` | An offer is an untrusted eligibility hint and contributes zero useful supply by itself. |
| `RelayReservation` | `crates/relay-pool/src/lib.rs` | A retained local reservation/terminal outcome is not a tunnel protocol, recipient delivery proof, or economic finality. |
| `StorageEvidence` | `crates/storage-match/src/lib.rs` | Shape does not authenticate assignment independence, an audit, or cross-account one-use state. |
| `StorageMatchReservation` | `crates/storage-match/src/lib.rs` | This is credential-local personal reciprocity, never a transferable token or provider lease schema. |
| `StorageSlashRecord` | `crates/storage-match/src/lib.rs` | It projects a bounded accounting record, not an appeal submission, repair workflow, identity penalty, or deletion authority. |
| `WorkUnitManifest` | `crates/work-verification/src/lib.rs` | The M0 manifest is intentionally incomplete and authorizes no execution; no runner or sandbox exists here. |

## Projection conventions

- Rust `u64` and `u128` values are base-10 JSON strings with no leading zero,
  except the value `0`. This avoids loss in JSON implementations whose numeric
  type cannot exactly represent them. `x-rust-maximum` records the exact Rust
  upper bound. Draft 2020-12 cannot compare the numeric value of a string, so
  the schemas bound its digit count but a projection codec must separately
  reject same-length values above that annotation.
- A nonzero opaque `u128` identifier uses the same representation but forbids
  `0`.
- `[u8; 32]` values are projected as exactly 64 lowercase hexadecimal
  characters. Lowercase hexadecimal is a choice of this JSON projection only;
  it is not a Wobbegong canonical-byte rule.
- Rust enum variants use their source spelling as JSON strings. A data-bearing
  enum is projected as a closed object with a `kind` discriminator.
- `Option<T>` fields remain required properties and use JSON `null` for
  `None`; this distinguishes absence from an accidental missing field.
- `BTreeSet<T>` is projected as a JSON array with `uniqueItems: true`. Array
  order is not canonical or semantically significant in this experiment.
- Every object is closed with `additionalProperties: false`. Unknown fields
  fail this experimental projection instead of implying future extension
  behavior.

The schemas encode straightforward local shape constraints and selected
state-shape invariants already enforced by the Rust implementation. They do not
encode all cross-field arithmetic, cross-record uniqueness, time ordering,
capacity, quorum-intersection, privacy, verifier, durable recovery, or external
authority checks. In particular, JSON Schema cannot establish that two nested
IDs match, one decimal-string value is less than another, a commitment covers
the intended bytes, or an injected verifier accepted a transition.

Several Rust wrappers also lack general public projection accessors today:
`storage-match` does not expose the inner `RecordId` or `CredentialId`, and the
generic owned-string forms of `RunnerId` and `CompatibilityClass` do not expose
their text outside their crate. These schemas therefore do not claim a working
external Rust round trip. Such accessors and explicit projection tests would be
required before using a generated binding.

## Moratoria and platform order

Both independent moratoria remain active. These files cannot activate a token,
wallet, reward, settlement, auction, validator network, slashing contract, or
other value-bearing behavior. They also cannot activate anonymous external job
intake, requester-supplied or arbitrary code, private AI work, training, or
fine-tuning. Work fixtures remain local, synthetic, fixed-runner model tests.

Any later implementation work follows the mandatory order: Linux desktop,
then GrapheneOS without Google dependencies, then broader Android, then Apple
platforms. These projection files prove support on none of those platforms.
