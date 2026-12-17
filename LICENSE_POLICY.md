# License policy status

On December 17, 2026, the owner approved publication of this source snapshot
and confirmed permission to include the `bit-loop` contributions and bundled
GIFs. The original development history remains private. Existing component
licenses and notices still apply. No project-wide source license has been
selected.

On December 16, 2026, the owner approved public distribution of the
Wobbegong 0.1.0 Linux binaries and confirmed rights to distribute the
included `bit-loop` contributions and bundled GIFs in those binaries.
The [binary release terms](licensing/WOBBEGONG_BINARY_RELEASE.txt) grant
recipients permission to download, install, and run the official packages.
The interim policy below describes the private testing program. Work on
licensing policy for the full source workspace remains open.

> **Interim private-testing policy accepted; public licensing deferred.**
> [ADR 0017](docs/adrs/0017-private-testing-and-deferred-public-licensing.md)
> records the owner's 2026-10-18 decision. No project-wide public license is
> selected. This policy is not a substitute for applicable license texts or
> qualified review of an actual distribution.

## Current state

The source workspace sets `publish = false` on every Rust crate.
The private testing program is by explicit invitation. The final project-wide
public license, top-level public
license text, DCO, CLA, contribution agreement, trademark policy, and third-party
notice process remain unresolved.

Manifest metadata is intentionally inconsistent while the choice is pending:
some crates name `AGPL-3.0-or-later`, `wobbegong-resource-ledger` names
`Apache-2.0 OR MIT`, and several crates have no `license` field. Those entries
do not resolve how the combined workspace, clients, protocol specifications,
SDKs, documentation, assets or contributions may be distributed. Do not infer
a selected policy from one manifest.

The current Linux desktop artifact, dependency, workspace-manifest and policy-
gap observations are recorded without a compatibility conclusion in the
machine-readable
[`licensing/linux-desktop/inventory.v1.json`](licensing/linux-desktop/inventory.v1.json)
and its [scope notes](licensing/linux-desktop/README.md). That internal evidence
snapshot does not resolve any item below or authorize distribution.

Repository access or source visibility is not a promise that reuse,
redistribution, relicensing or contribution acceptance is authorized. Obtain
appropriate legal advice and explicit permission. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for the current submission limitation.

## Accepted interim policy: private testing

This section covers the separate invitation-only testing program for
personal, noncommercial evaluation. Commercial use, company deployment,
resale, public redistribution, and invitations to additional testers receive no
permission under this policy. The owner may consider separate written exceptions
later; neither payment nor a request obliges the owner to grant one.

Use the [private-testing permission form](licensing/PRIVATE_TESTING.md) for each
tester and exact artifact. The form is unexecuted until its scope, existing
rights, dependency obligations, owner authorization, and tester acceptance are
recorded. Repository access, a product invite, or this policy alone is not that
grant. No human-test artifact is admitted by this documentation change.

Restrictions apply only to owner-controlled material for which the owner can
grant these permissions. Existing licenses, third-party notices, source offers,
and independently granted rights remain effective. If a restricted combined
artifact cannot satisfy its dependencies' terms, do not distribute that artifact
under the private-testing form. An SPDX field, `publish = false`, or calling a
build private is not a compatibility finding or a revocation of an earlier grant.

No public license, automatic future open-source conversion, commercial offering,
or final trademark policy is selected. A later recorded owner decision may grant
additional permissions for material whose rights the owner controls. It must
account for contributions and dependencies and cannot retroactively withdraw
rights already granted under applicable licenses.

The historical inventory records the earlier private testing decision.
The publication approvals above cover this source snapshot and the specified
Linux release. They leave production security requirements and both
moratoria in place.

## Options that a future public-licensing ADR must evaluate

The master plan records this starting hypothesis, not a decision:

| Artifact class | Candidate direction to evaluate | Questions that remain open |
| --- | --- | --- |
| Network server implementations | `AGPL-3.0-or-later` | Hosted-modification goals, dependency compatibility, linking/boundary analysis, operator adoption, notices and source-offer workflow |
| Store-distributed desktop/mobile clients | `MPL-2.0` or a permissive license | Apple/Google/store terms, static/dynamic linkage, update and extension boundaries, dependency compatibility and ability to keep reference clients replaceable |
| Protocol SDKs and integration libraries | `Apache-2.0` and/or `MIT` | Patent language, dual-license mechanics, ecosystem compatibility, generated code and examples |
| Protocol specification and conformance suite | An appropriate open specification/documentation license plus code license where needed | Fork/interoperability rights, patent commitments, trademark/conformance claims, test-vector and schema licensing |
| Documentation, diagrams, media and other assets | A separately stated open content policy | Attribution, third-party quotations/assets, generated material, privacy-sensitive fixtures and reuse of trademarks |
| Contributions | DCO or a carefully scoped CLA | Provenance assurance, inbound/outbound license, patent terms, employer authority, minors, bots/agents, sign-off mechanics, privacy and withdrawal limits |

The ADR may choose different licenses after review. It must explain why the
result is coherent across crate boundaries and platforms rather than merely
copying this table.

## Required decision evidence

Before selecting a policy, inventory:

- every crate, binary, client, server, daemon, schema, generated SDK, example,
  test vector, fixture, documentation file, diagram, logo/media asset and build
  artifact;
- first- and relevant transitive-dependency licenses, exceptions, notices,
  source obligations, patent terms and incompatible combinations;
- code copied or adapted from third parties and the provenance of generated or
  AI-assisted material;
- client/server/plugin/IPC/FFI boundaries and distribution/hosting modes;
- app-store, package-repository, container, managed-hosting and embedded-library
  requirements;
- contributor provenance, employer authority, DCO/CLA administration and
  historical submissions that may need permission or clean-room replacement;
  and
- trademark, project-name, compatibility/conformance and security-patch
  policies that licensing alone does not answer.

Qualified review should verify the exact versions and full texts. SPDX strings
are useful metadata but do not replace license files, notices or compatibility
analysis.

## Public-release blockers

For future release channels and artifact classes, complete the applicable
items below before distribution. The owner-approved 0.1.0 binary distribution
is covered by the decision at the top of this file.

1. an accepted ADR selects the license policy per artifact class and records
   alternatives, compatibility, migration and governance consequences;
2. complete authoritative license texts and required copyright/notice files are
   present and linked from affected artifacts;
3. every manifest/package/specification/documentation/asset has accurate,
   consistent licensing and publication metadata;
4. dependency and third-party-material inventory is reviewed, incompatible or
   unclear material is removed/replaced, and required notices/source are
   reproducibly generated;
5. the DCO/CLA/inbound contribution policy is selected and existing submissions
   have documented compatible provenance;
6. app-store and distribution-channel compatibility is reviewed for the actual
   client packaging and enabled features;
7. trademark and conformance-use rules distinguish compatible forks from
   project endorsement without blocking protocol interoperability;
8. SBOM, artifact provenance, source, hashes, signatures and reproducible-build
   status accompany the release as required by the master plan; and
9. [`README.md`](README.md), [`CONTRIBUTING.md`](CONTRIBUTING.md),
   [`GOVERNANCE.md`](GOVERNANCE.md), package metadata and release notes all state
   the same effective terms.

Changing `publish = false`, adding a `LICENSE` file, or normalizing SPDX fields
before this review does not by itself authorize a release.

## Interim handling

- Keep every crate private and non-publishable.
- Do not add or remove license metadata merely to make the workspace appear
  uniform; correct it as part of the accepted migration plan.
- Do not import third-party material with unclear or incompatible terms.
- Record source, author, license and modifications for any evaluated dependency
  or reference implementation.
- Do not promise that a submission can be merged or redistributed under a
  future license. The repository owner may defer it pending a documented basis.
- Treat a proposed change to licensing, DCO/CLA, trademarks or release rights as
  an ADR-level governance decision under [`GOVERNANCE.md`](GOVERNANCE.md).

The crypto-economic and workload-safety moratoria are technical/product gates;
licensing cannot lift either one. Conversely, lifting a moratorium would not
resolve licensing or authorize distribution.
