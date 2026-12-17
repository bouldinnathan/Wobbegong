# Governance

## Current interim state

Wobbegong is a private pre-alpha repository. It has no foundation, elected
council, formal multi-person maintainer team, membership body, public voting
process, treasury governance, release committee, or independent conduct and
security panels.

The repository owner currently has interim final responsibility for repository
access, scope, merges, ADR acceptance, releases, security handling, conduct
enforcement and policy changes. This document does not invent a personal name
or imply that those functions are separately staffed. Automated agents,
contributors, capacity providers, validators, community operators and users do
not acquire governance authority by doing work or holding a credential.

There is no public release. The current owner may seek advice and delegate a
task, but delegation is not permanent project office or decision ownership
unless recorded here or in an accepted ADR.

## Accepted private-testing stage

On 2026-10-18 the owner accepted
[ADR 0017](docs/adrs/0017-private-testing-and-deferred-public-licensing.md):
private, invitation-only personal evaluation with public licensing deferred.
The owner authorizes each tester and artifact using the
[permission form](licensing/PRIVATE_TESTING.md), following applicable rights,
dependency and test-admission review. This policy does not admit a particular
artifact or recipient. Company use and commercialization require separate
written authorization for the rights the owner controls.

Future public terms, exceptions, contribution rights, trademark policy and any
maintenance handover remain owner decisions. Earlier grants and third-party
terms retain their effect. There is no automatic future license conversion or
transfer of ownership when someone provides feedback or a patch. Security,
production activation, distribution and both moratoria retain their own gates.

## Current decision record

Decisions should be evidence-led and visible in the repository:

- [`MASTER_BUILD_PROMPT.md`](MASTER_BUILD_PROMPT.md) is the intended-product
  source of truth;
- accepted [ADRs](docs/adrs/) record consequential choices and supersession;
- [README](README.md), [architecture](docs/ARCHITECTURE.md), and
  [roadmap](docs/ROADMAP.md) record actual status and gates; and
- executable code and proportionate tests are evidence of only the behavior
  they exercise.

The owner resolves conflicts among proposals and records material decisions,
alternatives, consequences and migration in an ADR. Security-sensitive details
may be temporarily private while a vulnerability is remediated, but the final
public record for any future release must describe the decision and limitations
without exposing users or a live exploit.

## Interim change classes

- **Routine:** bounded implementation, tests, corrections and documentation
  aligned with an accepted design may use ordinary review.
- **Architectural:** identity, authorization, protocol, cryptography, custody,
  persistence/finality, economics, workload, privacy, platform, governance or
  licensing changes require an ADR.
- **Emergency security:** the owner may temporarily restrict access, revert or
  disable a boundary, embargo details and issue a development fix. Follow-up
  tests, documentation and an ADR are required when the change is consequential.
- **Release/policy:** a public release, license choice, contribution agreement,
  moratorium lift or governance transition requires explicit recorded approval
  and every applicable gate; ordinary merge approval is insufficient.

## Conflicts of interest

Decision participants must disclose relevant employment, vendor, hosting,
platform, integration, security-audit, paid-provider, validator, treasury,
wallet/token or close personal interests. The decision record should state how
a conflict was handled. A conflicted person may provide technical evidence but
should not be the sole reviewer of a future decision affecting that interest
when another qualified reviewer exists.

Token holdings, provider revenue, contributed storage/bandwidth/compute,
validator status, node/account/key count, donation, sponsorship and proof-of-
work confer no vote, maintainer role, moderation authority or protocol power.
The optional capacity federation is a service-settlement subsystem, never the
governance mechanism for Wobbegong or its communities.

## Required future governance before public growth

Before representing the project as community-governed or accepting broad public
participation, an ADR must define and staff at least:

- maintainer eligibility, appointment/removal, term or continuity, access and
  least-privilege responsibilities;
- module ownership and required review, including separation for cryptography,
  security, release/signing and economically sensitive code;
- proposal/RFC/ADR lifecycle, decision thresholds, objection handling,
  supersession and documented rationale;
- security response ownership, private encrypted intake, severity/embargo,
  remediation, coordinated disclosure and supported-version policy;
- conduct intake/enforcement with a private route, conflicts, confidentiality,
  proportionate action and independent appeal where feasible;
- release management, signing keys, reproducibility, SBOM/provenance,
  dependency review, platform evidence and rollback authority;
- contributor terms after the license/DCO/CLA decision;
- community/operator feedback without exposing private reports, user content or
  security-sensitive infrastructure; and
- succession, access recovery and project archival/fork continuity.

Role holders, contact paths and current staffing must be published without
claiming independence when one person fills several roles.

## Future decision process requirements

Consequential proposals should publish context, user impact, threat/privacy
changes, alternatives, compatibility/migration, operational/legal implications,
tests, rollout/rollback and unresolved risk. Allow a stated review window
proportional to impact, seek rough technical agreement, address substantive
objections, then have the authorized role record a decision. Silence, raw vote
count, social-media popularity, token wealth and node count are not technical
consensus.

Room/community governance remains independent of project governance. A local
community may choose its moderators and federation policy but cannot change the
portable protocol, another community or the project's release process.

## Transparency

A future public project should maintain accepted/superseded ADRs, roadmap and
release status; supported versions; security advisories and remediation;
dependency/audit limitations; license and contribution terms; named staffed
roles; material conflicts; conduct/moderation process metrics that protect
reporters; and release artifacts, signatures, SBOM and provenance.

Private personal, report, vulnerability, recovery, wallet and operator evidence
does not become public merely in the name of transparency. Aggregate small
cohorts only when they cannot be reidentified.

## Release and security authority

No production release may be approved until the release gates in
[`SECURITY.md`](SECURITY.md), [`docs/ROADMAP.md`](docs/ROADMAP.md), and the master
plan pass. The license policy and texts, monitored security channel, supported-
version policy, artifact signing/provenance, independent reviews and platform
evidence are explicit blockers.

Neither an owner decision nor an ADR can make an unimplemented property true.
Emergency authority cannot activate a live market, arbitrary workload, content
backdoor or silent security downgrade. The two moratoria require separately
named later ADRs and review evidence.

## Changing this governance

During the interim, the repository owner may amend this document with a clear
recorded rationale. The first multi-person governance transition requires an
ADR identifying actual role holders, authority migration, access changes,
conflict handling, decision/appeal thresholds and review date. Until then,
describe the project as owner-governed private pre-alpha work, not community
governance.
