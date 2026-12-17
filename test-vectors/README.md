# Language-neutral test vectors

This directory contains exact-byte fixtures intended for interoperability
testing plus current rejection checks. It does not contain protocol schemas,
generated bindings, demonstrated cross-implementation interoperability,
cryptographic approvals, or evidence that a format is safe for production.

[`registry.v1.json`](registry.v1.json) is a non-protocol evidence inventory. Its
artifact paths are workspace-relative and its SHA-256 values cover the complete
artifact bytes, including formatting and the final newline. These hashes are
fixture-integrity checks only; they are not Wobbegong protocol digests,
commitments, signatures, or state roots. Adding a vector set has no effect on
[`schemas/registry.v1.json`](../schemas/registry.v1.json).

## Legacy M0 quarantine

Everything below [`legacy-m0/`](legacy-m0/) is a synthetic, valueless legacy
fixture. It is non-normative, cannot be promoted, and cannot be copied or
renamed into a production vector family. A future production format needs a new
immutable identifier, an accepted governing decision, a published independent
schema/profile, and its own independently reviewed vectors.

Both the crypto-economic and workload-safety moratoria remain active. These
fixtures cannot activate issuance, transfer, reclamation, rewards, slashing,
wallets, markets, validators, external jobs, requester-supplied code, private AI
work, training, or fine-tuning. Passing a fixture proves only the exact behavior
named by that fixture.

## Representation rules

- Byte strings are complete lowercase hexadecimal with an even number of
  characters. No omitted prefix, ellipsis, base64 alternative, or host-endian
  integer is permitted.
- Values representing Rust `u64` fields are decimal strings so JSON consumers
  cannot silently round values above `2^53 - 1`.
- Within each positive case, every fixed 32-byte typed field uses a distinct
  sentinel value. This makes a field transposition change the canonical bytes
  instead of being hidden by equal fixture inputs.
- Every case includes its complete input, byte length, and SHA-256 fixture hash.
  Negative cases additionally record the base case and exact byte mutation, but
  consumers test the materialized `input_hex`; mutation metadata is review aid,
  not an alternate input definition.
- A positive codec case must encode its source to the exact input bytes, decode
  those bytes to the same source, and re-encode identically. A negative case
  must fail with the declared language-neutral error code.
- Unknown fields, duplicate identifiers, malformed numbers or hex, mismatched
  lengths or hashes, undeclared base cases, and mutations that do not reproduce
  the materialized input fail validation.

The first set,
[`recycling-command-v1.json`](legacy-m0/federation-recycling/recycling-command-v1.json),
covers one synthetic example for each public legacy recycling command and five
malformed inputs. Its scope is deliberately `codec-only`: syntactic decoding
does not mean that a command passes ledger invariants, verification hooks, or a
state transition. The registered Rust cross-check exercises the public codec;
the documentation validator independently implements the byte grammar instead
of calling Rust or generated code. Until stronger reviewed evidence is recorded,
the registry labels the set `reference-model`. That means the committed bytes
pass both the independent bounded Python byte-grammar model and the executable
Rust public-codec cross-check; it is not cross-implementation protocol,
JSON Schema/CDDL, cryptographic, ledger-semantic, or production evidence.

Do not regenerate committed bytes silently. A generator may emit a candidate or
run in comparison-only mode, but changing any source value, canonical byte,
expected error, immutable ID, or artifact hash requires review of the complete
diff.
