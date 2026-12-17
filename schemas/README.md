# Schema directory

This directory is reserved for versioned, language-independent Wobbegong
contracts. A file here is not automatically stable: every schema must declare
its identifier, version, status, compatibility behavior, and normative
canonicalization or explicitly state that it is a non-wire inventory.

## Current contents

`registry.v1.json` is a machine-readable documentation and evidence inventory
for the 107 required catalog entries. It is deliberately marked
`normative_protocol: false`; it is not a wire schema, generator input, or
additional required product contract. The offline documentation checker keeps
its names, statuses, counts, and repository evidence paths synchronized with
the human-readable catalog. For every Rust-only row it also verifies named
source symbols after masking comments/literals and a corresponding external-
crate compile probe. The documentation gate catches ordinary source/status
drift; the full workspace test gate proves those symbols are actually exported
through the crate API, so privatizing one cannot leave valid combined evidence.
A conservative lexical scan flags obvious required-name declarations or
re-exports on `absent` rows for review, but does not expand macros, evaluate
`cfg`, or prove crate-root visibility or absence. Every non-support file under
this directory must be registered.

`integration-capabilities.v1.yaml` is currently the only published
documentation schema. It normalizes the dated design/status matrix for exactly
twelve requested integrations. Every record says `runtime_supported: false`.
It is not a carrier protocol, adapter manifest, wire encoding, or proof that an
integration works. The offline gate accepts only its narrow canonical YAML
subset and validates every v1 header, required field, name, ID, enum, trust
record, nonempty requirement/limitation list, and review date; alternate
boolean spellings, aliases, duplicate keys, renamed fields, and partial records
do not pass.

There are no published OpenAPI, event, WIT, extension-manifest, protocol,
capacity, storage, custody, recovery, accounting, compute, wallet, market, or
federation schemas. Rust types and canonical encoders elsewhere in the
repository remain unstable implementation evidence, not files in this schema
set.

Quarantined [experimental M0 JSON projections](../experimental-schemas/m0-json-projections/)
and the separate [test-vector registry](../test-vectors/registry.v1.json) live
outside this directory. Neither changes a catalog row, defines a stable wire
format, or satisfies a missing product-schema requirement.

The exhaustive human-readable requirement/evidence/status projection is
maintained in [`docs/SCHEMA_CATALOG.md`](../docs/SCHEMA_CATALOG.md), with the
machine-readable projection in [`registry.v1.json`](registry.v1.json). Their
current totals are:

| Status | Count |
| --- | ---: |
| Published schema | 1 |
| Rust-only unstable | 9 |
| Absent | 97 |
| **Catalog entries** | **107** |

Of those entries, 101 are the explicitly named Section-19 schemas: eight have
exact public Rust types but no independent schema, and 93 are absent. The other
six entries are the integration-capability inventory plus the OpenAPI, event,
WIT, extension-manifest, and protocol schema families.

## Adding or changing a schema

1. Choose a stable reverse-domain schema ID and an explicit version. A
   breaking semantic or canonical-encoding change creates a new major/schema
   version; it never rewrites the meaning of an already published version.
2. State whether the artifact is a wire/storage contract, API/event/component
   interface, signed/hashed canonical object, or documentation/status
   inventory. Declare its authority and observer/secret boundary.
3. Define every field's units, bounds, optional/default behavior, invariants,
   lifecycle, replay/idempotency semantics, and behavior for unknown fields,
   values, and versions.
4. For signed, hashed, committed, nullified, deduplicated, or consensus data,
   publish normative canonical bytes: numeric encoding, ordering, duplicate
   rejection, text normalization, domain separation, and maximum size/work.
5. Add positive, negative, boundary, mutation, noncanonical, downgrade,
   cross-domain replay, and version-compatibility vectors. Critical formats
   require independent implementations and cross-implementation verification.
6. Link the schema to its ADR, protocol/design section, threat-model entry,
   implementation mapping, migration/recovery behavior, conformance suite, and
   release gate. Generated language bindings never become the normative source.
7. Update `docs/SCHEMA_CATALOG.md` and `registry.v1.json` together only after
   the artifact and its evidence actually exist. The offline checker requires
   exact agreement. A prose example or similarly named Rust type is not enough.

Target mandatory-shielded federation schemas and retained valueless M0 fixtures
must use visibly different identifiers and packages. Nothing in this directory
may quietly activate a token, wallet, reward, auction, validator network,
external job intake, arbitrary code, private AI work, or training/fine-tuning.

Catalog completion is not protocol completion. Schemas do not by themselves
provide cryptography, authorization, implementation correctness, durable
recovery, network interoperability, consensus finality, sandboxing, device
support, or independent security review.
