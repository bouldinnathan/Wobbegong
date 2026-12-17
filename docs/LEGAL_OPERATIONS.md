# Legal and policy operations

> **No legal advice.** This document is an engineering specification for
> configurable, replaceable operator workflows. It does not determine which
> law applies, classify any deployment or participant, provide legal advice,
> make the software automatically compliant, or replace advice from qualified
> counsel in every operating and user jurisdiction. Operators must verify
> current law, regulator guidance, platform terms, reporting channels,
> deadlines, privileges, notice restrictions, and recordkeeping requirements
> before enabling or relying on a workflow.

Wobbegong redistributes infrastructure and data custody; it does not remove
legal or policy responsibilities. A user, room owner, community, homeserver,
mailbox, opaque-shard host, relay, app publisher, external platform, or project
maintainer can control and observe different facts. Each independently operated
role needs its own review, contact, policy, and response procedure.

This document derives from [`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md)
and must be read with [`PRIVACY.md`](PRIVACY.md),
[`MODERATION.md`](MODERATION.md), and
[`THREAT_MODEL.md`](THREAT_MODEL.md). All workflows below are **future design**.
The repository has no operator console, notice system, legal hold, case store,
production client/server, public federation, wallet, or marketplace.

## Operating principles

1. **Determine the role before the action.** Identify which entity controls the
   account, room policy, ciphertext, plaintext, key, log, shard, cache,
   directory entry, payment/settlement fact, signing key, app listing, or
   public copy. Route requests to that role's independently operated contact.
2. **Do not promise automatic compliance.** A configured workflow supplies
   fields, authorization checks, audit, notices, and review reminders. Counsel
   determines applicability, legal basis, exceptions, deadlines, and outcome.
3. **Collect and disclose the minimum.** Ask for a precise target and scope;
   return or preserve only data the responding role actually controls and is
   authorized or required to process.
4. **E2EE does not create immunity or a backdoor exception.** If a role lacks
   plaintext or a key, its workflow reports that fact; it does not silently
   scan, demand a federation-wide key, add key escrow, or collect content from
   endpoints merely for convenience.
5. **Separate policy, safety, and legal authority.** A community-rule decision,
   external-platform request, copyright process, emergency containment,
   preservation request, and compelled legal process are different case types
   with different reviewers, evidence, notice, appeal, and retention.
6. **Preserve due process and safety.** Record reasoned action or no-action,
   effective scope, policy/law claimed, user notice when permitted, evidence
   access where appropriate, appeal/redress, reversal, and expiry.
7. **Do not centralize sensitive evidence by default.** Cases stay with the
   responsible operator. Cross-operator referral discloses only a scoped case
   capability or minimum routing information unless a lawful, authorized
   transfer is separately approved.
8. **Make uncertainty explicit.** Ciphertext, pseudonyms, IP/timing records,
   push identifiers, payment facts, and immutable commitments may still be
   personal or regulated data. “Opaque,” “shielded,” “federated,” “nonprofit,”
   “self-hosted,” and “open source” are not legal classifications.

## Role and data-flow matrix

Every deployment must replace this design inventory with named legal entities,
jurisdictions, contacts, vendors/subprocessors where applicable, actual fields,
retention, refusal/deletion authority, and escalation paths.

| Role | Controls and may act on | Normally observes or retains | Cannot assume or decrypt | Required response routing |
| --- | --- | --- | --- | --- |
| User/authorized endpoint | Local account/device, local plaintext/copies/indexes, exports, selected report evidence, contribution consent, recovery and future wallet secrets | Authorized room/job plaintext, contacts, local metadata, keys, selected backups | Authority over other recipients, rooms, providers, remote copies, or operator logs | Client support/security contact for software issues; responsible room/provider/platform for their controlled data; local emergency resources as appropriate |
| Room owner/admin/moderator | Room membership, role/policy state, retention/retraction authority granted by the room, reports in its queue | Room policy and membership; user-disclosed report evidence and bounded context | Homeserver-wide data, unrelated rooms, endpoint copies, opaque provider shards, identity root, or wallet | Published room/community moderation and appeal contact; escalate service/legal issues to hosting operator |
| Community operator | Community roles/rules, rooms, federation policy, integrations, moderation workflow and public copies it publishes | Community metadata, policy/audit state, reports and content deliberately disclosed to it | Private content outside authorized membership/reporting, remote provider records, or another community's history | Community policy, privacy and legal contacts; route hosted-service data to homeserver where separate |
| Homeserver/managed communications host | Local accounts, encrypted queues/storage, server logs, API/federation delivery, local abuse and service policy | Account/network metadata, bounded routing state, encrypted events/objects, deliberately disclosed evidence | Native E2EE plaintext or content keys unless separately and conspicuously joined | Named operator privacy, abuse, security and lawful-process contacts; project is not the default recipient |
| Public/private mailbox host | Locally stored opaque request/envelope records, TTL, service access and abuse policy | Ciphertext envelope, recipient-scoped handle, size/timing/route, persistence and access attempts | Message plaintext, room key, sender social graph, or recipient-device acknowledgment | Host's own abuse/privacy/legal contact for records and bytes it controls |
| Opaque-shard storage host | Locally controlled shard, lease, audit/retrieval service, expiry and lawful local refusal/deletion | One padded ciphertext shard, opaque handle, size/timing/lease/evidence metadata | Object plaintext, filename, room identity, complete object, content key, proof of global deletion | Host operator contact; require precise local shard/lease capability or other authorized locator |
| Cache/seed node | Locally cached encrypted blocks, serve capability, TTL and egress policy | Rotating object/epoch handle, verified block ciphertext, request/traffic metadata | Content plaintext, durability authority, global object state or room membership | Node operator where a contact is published; expiry/revocation path otherwise |
| Repair steward/placement witness | Exact scoped repair proposal/evidence and authorized replacement operation | Ciphertext/shard association, topology, sizes, timing, coding/evidence metadata | Content key, room authority, arbitrary delete/overwrite or unrelated renewal | Steward/witness operator and selecting controller; conflicts route to independent appeal/review |
| Recovery guardian/state witness/vault host | One scoped share, key-plane checkpoint, encrypted vault/catalog or freshness response assigned to that role | Recovery policy/generation and route metadata; one sub-threshold share or encrypted blob | Corresponding payload/locator/proof join coordinate, room semantics, active identity key, or universal recovery power except explicit `(1,1)` escrow | Guardian/witness/vault contact under enrolled recovery policy; no project recovery desk |
| Resource-ticket/payment issuer or spent-state witness | Domain-local permits, allocation/spent records, epochs and refusal policy in retained designs | Scoped commitments/nullifiers and service/accounting metadata under its privacy profile | Conversation/object semantics, personal storage-match value, or authority outside its domain | Issuer/witness operator, accounting appeal and security contact |
| Future work requester, scheduler, compute provider, or verifier | Its exact manifest, scheduling/assignment decision, isolated runner, selected input/output/checkpoint, service evidence, refusal, and retained-case policy | Job-scoped identifiers, resource/runtime/network evidence and only the plaintext explicitly disclosed to a named decrypting task recipient | Room, identity, recovery or unrelated job keys; host/LAN access outside the manifest; generic proof of correctness, deletion, legal compliance, or authority over another role | Each independently operated requester/scheduler/provider/verifier publishes its own security, privacy, dispute and legal route; conflicts go to the contract's independent review path; external jobs remain unavailable under the workload-safety moratorium |
| Future capacity-federation member/treasury/clearing validator | Member registration, treasury authorization, shielded transition validation, contracts, final roots and member/default policy | Minimum settlement commitments, nullifiers, proof/contract commitments, aggregate movements and network metadata | Messages, rooms, contacts, plaintext bids, provider locations, task payloads, content keys or moderation authority | Federation/member/treasury/validator contacts named by signed policy; unavailable under the crypto-economic moratorium |
| Relay/TURN/SFU/media edge | Local connection acceptance, scoped forwarding, logs/quotas, local refusal and incident handling | Endpoint/adjacent route data, traffic timing/volume; minimum TURN/SFU/RTP metadata | Native message/media plaintext or usable content/media key | Independently operated relay/media contact and hosting/network provider where applicable |
| Carrier adapter/external platform operator | Its account/API, platform objects, enforcement and lifecycle policy | Required platform account/channel/object identifiers, ciphertext carrier payload, timing/size and provider telemetry | Wobbegong identity authority or plaintext hidden inside an opaque supported mode | External platform's official process plus local adapter operator; do not misroute platform requests to project maintainers |
| Importer/exporter/publishing endpoint | User-selected source/destination, local staging, explicitly published copy and provenance | Selected plaintext and source credentials/data under exact authorization | Ambient history or authority to forward source data outside provider/user authorization | Endpoint/operator plus source/destination provider contacts and lifecycle process |
| Object store, ownCloud, or optional Sia renter/provider | Locally held ciphertext/object/contract records and service policy | Encrypted objects/shards, object/contract handles, size/timing/network/payment metadata | Native plaintext, identity/room keys or recipient delivery status | Actual renter/store/provider contact; Wobbegong project has no control over independent storage |
| Directory/DHT/rendezvous/bootstrap provider | Its records, retention, query access and abuse policy | Minimal public/blinded handles, record/query/network timing data | Private room/content, portable identity secret, unshared route candidates or content keys | Provider operator contact; route identity disputes to identity/key-consistency process |
| Push service/OS vendor | Device/app routing and wake delivery under platform terms | Opaque wake hint, device/app token, IP/timing and platform telemetry | Native message plaintext/key under the required generic path | OS/push provider process and app publisher for app-controlled records |
| Bot/plugin author or remote integration operator | Published code/service, manifest claims, destination, downstream processing and support | Only approved events/fields/plaintext class and network/account metadata | Unapproved rooms/history/keys; no admin privilege merely because installed | Publisher's declared privacy/security/abuse contact; registry handles only registry-controlled facts |
| Registry operator | Listings, signatures/attestations it hosts, trust labels, takedown and security notices | Publisher/package metadata, download/query/account/network records | Running remote-service internals, downstream data, user room content or universal revocation authority | Registry notice/appeal/security process; package publisher remains separately accountable |
| Managed infrastructure host | Machines/services and operational records named in its contract | Whatever the deployed role exposes plus host/network/admin metadata | Any data cryptographically unavailable to it; no assumption that contract language changes technical access | Contracted host/operator contacts and customer-controller workflow |
| App-store publisher and app store | App listing, package/signing/release metadata, store account, reviews and platform policy | Distribution/account/device/purchase or diagnostics data under store behavior | Self-hosted service data and E2EE plaintext not submitted to it | App publisher policy/support plus official store review/appeal/legal channels |
| Project maintainers | Source repository, project-operated services if any, releases, security process, trademarks and project governance | Public contributions/issues and only the telemetry/service data of roles they actually operate | Independent deployments, communities, user content, provider shards, wallets, legal cases or global moderation | Project security/governance contact for project-controlled scope; refer independent-role matters without collecting their evidence |

Combining roles changes the row. For example, a homeserver that also operates a
relay, report endpoint and managed bot has the union of those data flows. It
must disclose that consolidation and may no longer claim those roles are
independent for privacy, quorum, audit, placement, recovery, or governance.

## Response contacts and request routing

Each independently operated role should publish machine-readable and human-
readable contacts for security, privacy/data requests, abuse/policy notices,
copyright where applicable, lawful process, emergency/safety escalation, and
appeal. One contact may fill several functions for a small friends deployment,
but the UI and response record must still identify the capacity in which it
acts.

A request router resolves the target without becoming a central evidence
collector:

1. identify the exact account, room/community, server, public copy, ciphertext
   object/shard/lease, integration, app listing, external-platform object, or
   future settlement record;
2. determine which operator controls the requested action/data;
3. reveal only the minimum contact and opaque scoped locator needed to reach
   that operator;
4. warn when the requested operator cannot decrypt or does not control the
   target;
5. record referral, delivery status and expiry without copying the full case;
   and
6. avoid telling one operator about unrelated roles, room members, providers,
   wallet owners or content.

No project-operated global notice portal is required. A deployment may offer a
convenient router, but it remains replaceable and cannot imply authority over
independent nodes.

## Common case record

All workflow types should use a versioned, access-controlled case model with:

- case type, identifier, responsible operator/role and response contact;
- requester identity/contact and authentication evidence appropriate to the
  case, with protected/pseudonymous reporting where permitted;
- jurisdiction and authority claimed by the requester, clearly marked as a
  claim pending review;
- precise target, scoped object/account/service identifiers, requested action,
  affected data categories and date range;
- source, receipt time, acknowledgment, deadlines, priority/emergency claim and
  extension history;
- governing community/operator policy version and legal basis or obligation
  identified by qualified review, rather than hard-coded universal conclusions;
- authenticity, completeness, conflict, privilege/confidentiality and minimum-
  necessary review notes;
- related preservation, disclosure, action/no-action, refusal, de-indexing,
  suspension, correction, deletion and export records;
- affected-user notice status, reason for any delay/prohibition, appeal/redress,
  reversal and transparency-report category;
- evidence/data access log, encryption, recipients, transfers, retention,
  review date and expiry/disposition; and
- an immutable audit of case-state actions without putting private content or
  globally linkable personal identifiers into a public ledger.

The case system must support data minimization, field-level access, protected
moderator/reporter identity, dual control for high-risk disclosures, conflict
recusal, safe attachment handling, audit export and recovery. It must not use a
capacity token, validator vote, node count, or paid proof as legal authority.

## Privacy and data-rights workflow

This workflow is configurable because the responsible entity, applicable data
rights, identity verification and response duties vary.

1. **Publish an inventory and notice.** Identify the operator, roles, purposes,
   data categories, sources, recipients/vendors, international/role transfers,
   retention, security, user controls, contacts and complaint routes. Describe
   technical observer sets rather than saying only “encrypted.”
2. **Receive and classify.** Distinguish access, portable export, correction,
   deletion, objection/restriction, consent withdrawal, account unlinking and
   questions. Determine which requested data and role are actually controlled.
3. **Authenticate proportionately.** Reuse an authenticated device/session or
   scoped signed challenge where possible; do not collect raw government ID by
   default. A data request must not become account-recovery or social-graph
   enumeration authority.
4. **Search controlled systems.** Query only applicable local account,
   ciphertext, metadata, report, integration, provider, telemetry and case
   records. Document data that is technically unavailable, held by another
   operator, already expired, or preserved under a reviewed requirement.
5. **Preview and act.** Export in a portable, provenance-preserving format;
   correct controlled bindings/records without rewriting signed history;
   delete only within valid authority; route separate requests to independent
   roles without centralizing their data.
6. **Respond and record.** Provide action, partial action, refusal/limitation,
   remote-unknown state, appeal/complaint route and retention result under the
   reviewed jurisdictional process.

Maintain processor/vendor/subprocessor records where applicable, consent and
withdrawal records only where the deployment relies on them, privacy-by-design
review for new data flows, and a breach-response linkage. The workflow cannot
prove a remote host or recipient erased its independent copy.

## Illegal-content and operator-policy notice workflow

The intake form requests a precise object/location and the policy or legal
basis claimed; vague demands for a whole identity, community, server or
federation require narrowing and review. The responding role:

1. authenticates the notice channel/requester as the configured process
   requires and acknowledges receipt without admitting a conclusion;
2. checks target, jurisdiction, role/control, completeness, urgency, conflicts,
   duplication, preservation and whether private evidence was user-authorized;
3. applies an immediate narrowly scoped safety hold only when its reviewed
   emergency policy permits, then sends it for prompt contextual review;
4. records reasoned action, partial action, referral, refusal or no-action with
   scope and duration;
5. notifies affected users when permitted, provides reasons/evidence access as
   appropriate, and offers appeal/redress; and
6. includes a privacy-preserving category in transparency reporting.

Possible technical actions are limited to the operator's authority: local
delivery refusal, account/service restriction, de-indexing a controlled public
listing, stopping a controlled publication, room-authorized action, capability
revocation, lease nonrenewal, locally controlled shard/object deletion, or
defederation. E2EE does not authorize the operator to obtain keys, and opaque
storage does not establish that the host knows content semantics.

## Copyright notice and counter-notice workflow

Where counsel determines that a copyright safe-harbor, notice/counter-notice,
or repeat-infringer process is applicable to a role, the operator can configure:

- intake fields required by the applicable process, exact location/object and
  complainant attestations/contact;
- authorization/completeness and misidentification/fraud checks;
- prompt action or reasoned no-action within the responding role's actual
  control, without treating a plaintext work title as authority over arbitrary
  encrypted shards;
- notice to the affected user and access to the received notice where allowed;
- counter-notice intake, authentication, forwarding, waiting/reinstatement or
  continued-action decision under reviewed deadlines;
- repeat-infringer policy scope, warnings, appeals and account linkage limits;
  and
- bounded evidence/case retention and transparency reporting.

The workflow must not use content hashes as a universal plaintext blacklist,
scan all E2EE rooms, infer infringement from ciphertext, or claim that deleting
one provider copy removes recipient/export/external-platform copies.

## Child-safety and age-appropriate workflow

Child-safety obligations, age thresholds, reporting, retention and notice vary
by jurisdiction and role and require specialized counsel. Configuration may
provide:

- age-appropriate defaults for discovery, direct messages, unknown-sender
  requests, location/presence, direct-IP paths, remote embeds, rich
  notifications, recording/publishing, contribution and external integrations;
- restricted spaces, guardian/household controls only under an explicit model,
  block/report/emergency controls, trained response access and appeal;
- separate handling for imminent danger, suspected reportable material,
  ordinary policy violations and malicious/false reports;
- jurisdiction-specific escalation/reporting contacts, preservation, notice
  restrictions, access audit and review/expiry; and
- minimum age-band or anonymous credentials if required, kept outside the
  portable identity core. Raw identity documents are not retained by default.

No workflow silently introduces general monitoring, client-side scanning,
content-key escrow, or a universal reporting endpoint. If a selected deployment
requires a materially different technical boundary, it needs an explicit ADR,
updated threat/privacy analysis, informed user disclosure and independent
review before implementation.

## Lawful-process workflow

Requests for disclosure, interception, search, seizure or account action are
handled by the entity that controls the requested system/data, with qualified
review. A configurable workflow must support:

1. authenticating the issuing authority and secure channel;
2. recording the instrument, jurisdiction, service, target, scope, date range,
   authority claimed, deadlines, secrecy/user-notice terms and preservation;
3. counsel review of validity, applicability, conflicts, privilege,
   extraterritorial issues, available challenge/narrowing and emergency claims;
4. determining exactly what the role possesses and can technically access;
5. narrowing, objecting, challenging, referring or refusing when appropriate
   under that review;
6. dual-controlled collection and disclosure of the minimum approved data with
   integrity/provenance and a recipient manifest;
7. no creation of a content backdoor, general monitoring capability,
   federation-wide view key, undisclosed decrypting participant or data the
   role does not otherwise possess; and
8. user notice when legally permitted, later notice review, appeal/redress where
   applicable, audit, retention/return/destruction and transparency reporting.

If an operator has only ciphertext, opaque handles or metadata, the response
describes and limits itself to those records. A relay cannot supply room
plaintext; a shard host normally cannot name the file; a validator cannot
supply messages; project maintainers cannot disclose independent deployment
data they do not possess.

## Preservation workflow

A preservation request or litigation/incident hold is separate from a merits
decision and never silently changes the original data's access purpose. After
qualified review, the responding operator records basis, exact controlled
scope, data categories, start, authority, recipients, access conditions,
review cadence, expiry/renewal, notice status and final disposition.

Held data is logically and cryptographically segregated where practical,
encrypted under a hold-specific access policy, excluded from ordinary deletion
and compaction only for the approved scope, access-logged, and unavailable to
moderation, analytics, training, capacity earning, or unrelated cases. A hold
does not authorize acquisition from endpoints or independent operators that do
not already provide the data through a valid process.

At every review/expiry the operator renews under current authority, releases to
normal retention/deletion, or records another lawful disposition. The UI and
case response say `preserved` for the held controlled copy; they never say
`erased` while it remains held.

## Sanctions and export-control workflow

Where a deployment's counsel determines sanctions, export-control, encryption-
distribution, restricted-party, region, end-use or technology controls apply,
the operator can configure review flags for:

- deployment, hosting and support locations;
- app/package and cryptography distribution channels;
- managed-service customers and vendors;
- future capacity-federation member/provider/validator jurisdictions,
  treasuries, settlement destinations, resource classes and task/end-use; and
- appeal, false-match, license/authorization, update and record-expiry paths.

The software does not make a legal restricted-party determination, infer one
from an IP address alone, or make token/network consensus a legal oracle.
Blocking one role must not silently delete identity or room state. The current
crypto-economic moratorium prohibits a live token/market, bridge, or cash path;
the independent workload-safety moratorium prohibits an external anonymous job
market, requester-supplied or arbitrary code, private AI work, and training or
fine-tuning regardless of configuration.

## App-store and platform-review workflow

Every native distribution target maintains a current review checklist for its
actual platform, package and feature set. It should cover, as applicable:

- app identity, publisher contact, privacy notice, data inventory and store
  data-safety/privacy labels matched to packet captures;
- account creation, deletion, export, sign-in method and external account/link
  behavior;
- E2EE, cryptography/export review, notification, background, VPN/network,
  microphone/camera/screen-capture, accessibility and child-directed behavior;
- user-generated content rules, block/report/moderation/contact, appeals and
  response staffing;
- bots/extensions, remote code and content, official external-provider APIs,
  YouTube disclosure/controls and source-policy deadlines;
- contribution, battery/network/storage use, foreground services, mobile leaf-
  client restrictions and no hidden resource sharing;
- any later token, wallet or marketplace functionality only after the economic
  moratorium is explicitly lifted and separate store/legal review completes;
  and
- signing, entitlement, package provenance, update/rollback, incident and store
  appeal records.

Platform rules change. Recheck official policy before every submission and
material feature change. A cross-target Rust compile is not an app review,
signed package, platform support claim, or evidence that a workflow satisfies a
store rule. Delivery remains Linux desktop, GrapheneOS, broader Android, then
Apple under [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md).

## Security incident and breach-response linkage

Security incident response and legal/privacy breach assessment are related but
not interchangeable. The future workflow must:

- receive reports through a published private channel without asking reporters
  to place plaintext content, production secrets, wallet material or live
  exploit data in public issues;
- identify affected component, operator roles, versions, keys/tokens, data
  categories, observer sets, time range and independent deployments;
- contain and preserve narrowly, rotate/revoke scoped credentials, patch and
  verify without destroying necessary evidence or silently expanding access;
- route jurisdictional notification assessment to each affected operator's
  qualified reviewers rather than making project maintainers the global
  controller;
- communicate known facts, uncertainty, mitigations, affected-user actions and
  correction updates; and
- document root cause, tests, dependency/provenance impact, case retention and
  lessons without publishing sensitive exploit or user data.

## Jurisdiction-specific review

The following sources are illustrations named in the master plan, not a claim
that any one applies to every deployment:

- the [EU Digital Services Act](https://eur-lex.europa.eu/eli/reg/2022/2065)
  illustrates role-sensitive notice/action, explanation, redress and
  transparency questions;
- [17 U.S.C. Section 512](https://uscode.house.gov/view.xhtml?edition=prelim&num=0&req=granuleid%3AUSC-prelim-title17-section512)
  illustrates why some operators may need a reviewed copyright notice,
  counter-notice and repeat-infringer process;
- [18 U.S.C. Section 2258A](https://uscode.house.gov/view.xhtml?req=%28title%3A18+section%3A2258A+edition%3Aprelim%29)
  illustrates why specialized child-safety reporting review may be required;
  and
- the [EDPB blockchain guidance](https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf)
  is a review input for any later immutable/shielded settlement design, not a
  declaration that shielded commitments are outside data-protection law.

Before launch and after material changes, deployment-specific review records:

- every operating, hosting, user, provider, validator, distribution and data-
  transfer jurisdiction relevant to the role;
- whether counsel classifies that exact role as conduit, caching, hosting,
  platform, communications, reporting, payment/market, publisher, processor,
  controller or another category, without copying a label across roles;
- applicable privacy/data, consumer, communications, content, copyright,
  child-safety, evidence/preservation, law-enforcement, sanctions/export,
  accessibility, app-store and employment/volunteer-moderator obligations;
- contacts, agents/representatives, vendors, policy versions, response targets,
  records, notices, insurance and escalation; and
- change-monitoring owner, next review date and features disabled until review.

The project must not state that AGPL or another license, nonprofit/friends-only
operation, E2EE, federation, opaque shards, a blockchain, or self-hosting
creates immunity or a universal classification.

## Deletion versus preservation

Deletion is authority-scoped. The product distinguishes:

- local deletion and local key/index removal;
- room-authorized retraction or retention expiry;
- stop-renewal/capability revocation for an encrypted object;
- deletion by a host of a locally controlled shard/object/log/account;
- remote request, remote acknowledgment and remote-unknown state; and
- a reviewed preservation requirement applying to one operator's controlled
  copy.

When a valid hold conflicts with an otherwise valid deletion request, the
operator does not report the held copy as erased. It records the request,
deletes every eligible non-held controlled copy, restricts and segregates the
held copy, explains the partial/limited result and redress route where legally
permitted, reviews the hold, and completes deletion or another authorized
disposition after release.

`Remote acknowledged` is a peer claim, not physical-erasure proof.
Crypto-shredding affects only eligible controlled keys/copies and cannot revoke
recipient memory, screenshots, exports, hostile hosts, outside backups or
external-platform copies. A public immutable commitment may remain correlatable
even when underlying content is gone; avoid personal or semantic identifiers in
such state and review the future ledger before activation.

## Capacity, settlement, and workload operations

Personal 1:1 storage matching is nontransferable local/domain entitlement, not
money, a moderation tool, or proof about content. A storage slash is a bounded
evidence-based accounting action with repair/grace/appeal, not punitive content
deletion, identity punishment or a reporting bounty.

Any future capacity federation needs separate review for member/validator
roles, fixed-supply shielded data, wallet backup, service contracts, tax/fee
records, treasuries, bonds/slashes, disputes, private bids, scoped disclosures,
provider/task jurisdictions, consumer/market/payment characterization,
sanctions/export issues, defaults and exit. Shielded state still has network,
cohort, provider, task and disclosure observer sets.

A work provider/verifier is a conspicuous decrypting principal for the exact
task data it receives. Task privacy, data authorization, output rights,
confidentiality, retention/deletion, cross-border processing and workload/end-
use review are job-specific. A sandbox signature, TEE, result hash or policy
document is not proof of lawful data use or deletion.

## Current implementation, licensing, and moratoria

The current Rust crates have no legal-operation or moderation database, notice
intake, verified operator directory, case routing, preservation lock, disclosure
export, transparency-report generator, jurisdiction rules engine, app package,
wallet or public service. Bounded M0 storage, relay, work, clearing and
recycling records use synthetic/valueless fixtures and do not establish an
operator's legal classification or compliance.

The project has not selected one coherent repository licensing/governance
policy. Public release is blocked until an ADR chooses compatible server,
store-client, SDK/specification and contribution terms and the actual license
texts, DCO/CLA choice, trademark rules and app-store compatibility are reviewed.
The master plan's AGPL/MPL/permissive split is a hypothesis, not the current
license grant.

Two independent gates remain active:

- the **crypto-economic moratorium** prohibits a live or value-bearing token,
  wallet, reward, validator network, auction, market, bridge, cash path,
  slashing contract and economically valuable external service; and
- the **workload-safety moratorium** prohibits external anonymous job intake,
  requester-supplied/arbitrary code, private AI work and training/fine-tuning.

No legal configuration lifts a technical moratorium. No passing simulation,
friends-only use, store approval or counsel review silently activates a gated
feature. A later ADR must name the exact authorized capability and the completed
security, privacy, economic, workload, jurisdiction and independent-review
evidence. Lifting one gate never lifts the other.

## Operational verification gates

Before claiming an operator workflow is supported, the project must:

1. publish the deployment-specific role/data-flow/contact matrix and verify it
   against packet captures, stores, logs, vendors, integrations, backups,
   policies and actual technical permissions;
2. test case intake/authentication, exact target routing, duplicate/replay,
   malicious attachments, conflict/recusal, minimum disclosure, dual control,
   notice delay/review, deadline/expiry and crash recovery;
3. exercise action, partial action, referral, refusal/no-action, user notice,
   evidence access, appeal, reversal, export, deletion, preservation, release
   and transparency outcomes for each enabled workflow;
4. prove E2EE/private-room data is not silently collected and that a role can
   accurately return only ciphertext/metadata when that is all it controls;
5. reconcile deletion with preservation without erasing held data, retaining
   unrelated data, extending a hold silently, or reporting remote copies gone;
6. review every jurisdiction, vendor and platform against current official
   sources and qualified counsel, record disabled/unresolved features and set a
   next review owner/date;
7. test accessibility, localization, safe evidence display, protected reporter/
   moderator identities, security incident linkage and small-community manual
   fallbacks; and
8. complete independent security, privacy, trust-and-safety and legal-
   operations review before a production compliance or operational-readiness
   claim.
