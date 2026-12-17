# Moderation and abuse response

Wobbegong's moderation target is layered community control compatible with
end-to-end encryption. It does not give homeservers, carriers, storage hosts,
the project, or a federation a universal content key. Private-room evidence is
disclosed by an authorized participant, with an exact preview of the selected
plaintext and context.

This document specifies future product and operator behavior from
[`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md). The current repository
has no client, room authorization engine, report queue, moderator console,
advisory network, automated moderation service, or production federation. The
implemented M0 resource state machines are not moderation systems.

## Goals

- Give people immediate local protection without waiting for an operator.
- Let rooms and communities define understandable, inspectable rules and roles.
- Let homeserver operators protect their own accounts, storage, delivery, and
  federation boundary without rewriting another operator's signed history.
- Enable privacy-preserving reports with bounded user-selected E2EE evidence.
- Make moderation decisions scoped, attributable, reasoned, reversible where
  possible, appealable, and observable without exposing reporters or content.
- Contain spam, raids, phishing, malicious files, compromised bots, resource
  exhaustion, open-relay abuse, fake capacity, and hostile work independently
  of content decryption where possible.
- Protect volunteer moderators with appropriate access, workload, and trauma-
  aware controls.

## Non-goals

Moderation does not provide:

- a project-wide universal blocklist, central moderation authority, or content
  backdoor;
- invisible server-side plaintext scanning of native E2EE rooms;
- proof that a report is truthful merely because its disclosed event is
  authentic;
- an irreversible identity or community ban based only on a raw report count,
  classifier, advisory, IP address, token balance, or Sybil-prone node count;
- global erasure from recipient devices, hostile providers, screenshots,
  exports, external platforms, or backups;
- proof that different accounts, keys, IPs, devices, or advising servers are
  controlled by independent people; or
- immunity from operator-specific legal duties. Operational legal workflows
  are specified separately in
  [`LEGAL_OPERATIONS.md`](LEGAL_OPERATIONS.md).

## Layered control and authority

| Layer | Authority | Typical actions | Explicit limits |
| --- | --- | --- | --- |
| Personal endpoint | One user over their local experience and incoming requests | Block, mute, filter, hide, local delete, message-request policy, attachment/link quarantine, notification and remote-content control | Cannot change another member's history, membership, lease, or local state |
| Room/community | Current authorized room/community governance under its versioned policy | Roles, membership, slow mode, quarantine, kick/ban, room retraction, retention, content rules, recording/publishing consent | Authority is scope-bound; it does not control unrelated communities, identities, providers, wallets, or personal devices |
| Homeserver/operator | The operator over its local accounts, storage, delivery, APIs, federation and hosted services | Account/service restrictions, delivery refusal, quotas, storage action, federation allow/grey/deny, incident and legal workflows | Cannot decrypt native content it was never given, forge room authority, rewrite signed remote history, or promise global deletion |
| Inter-server advisory | A signing issuer provides a recommendation to independent operators | Warn about a campaign, actor scope, malicious domain/file pattern, or compromised integration | No direct authority; every recipient chooses trust, scope and action; raw advisory counts are not independent proof |

Personal action remains personal. A room decision governs its named room or
community scope. A homeserver decision governs the operator's own service.
Defederation affects future/local exchange and must not rewrite already signed
local history. An advisory is never an automatic global command.

Resource contribution, token wealth, provider earnings, validator status,
server count, account count, and claimed capacity confer no room membership,
moderation authority, reputation weight, or protocol governance power.

## Roles and authorization

The understandable default roles are **Owner**, **Admin**, **Moderator**,
**Member**, **Guest**, and **Bot**. Deployments may add policy-as-code and room
overrides, but the authorization model remains default deny and must define:

- the exact resource, action, scope, subject, and policy version;
- multi-role composition, inheritance, explicit grant/deny precedence, room
  overrides, service/bot restrictions, federation authority, and break-glass
  ownership;
- an effective-permission trace answering “Why is this allowed or denied?”;
- permission diff before save, `view as user/bot`, dry-run, audit, and rollback;
- atomic last-owner protection in the server/API rather than only in the UI;
  and
- a machine-readable authorization specification, conformance vectors, and
  property tests recorded through an ADR before implementation.

A bot is a separate, visible service identity. A command-only bot receives only
invocation fields and is not a general room member. A bot or service that needs
continuous plaintext is a conspicuous decrypting participant requiring the
room's exact consent and a new key epoch. Admin installation alone is not user
consent to disclose private content.

## Personal safety controls

Personal controls run first and remain available when community moderation or
federation is offline:

- message requests and sender quarantine for unknown users;
- block, mute, keyword/content-warning filters, mention controls, and safe
  notification defaults;
- links displayed with Unicode/confusable and suspicious-domain handling;
- remote media, embeds, avatars, fonts and URL previews blocked until consent;
- bounded sandboxed previews, archive-bomb limits, executable warnings,
  quarantine, and optional local malware scanning;
- per-sender attachment, call, invite and request policies;
- local evidence preservation and report composition without automatic upload;
  and
- export, device/key revocation, session revocation, and local delete controls
  that remain usable during suspension where safety permits.

The client must not guilt or penalize someone for declining contribution,
reporting, blocking, direct-IP exposure, remote content, a bot, recording, or a
publishing endpoint.

## E2EE report workflow

### 1. Start locally

An authorized endpoint begins a report from an event, user, room, call,
attachment, integration, provider interaction, or service outcome. Nothing is
disclosed merely by opening the report UI. The client identifies the receiving
operator and the policy version that applies.

### 2. Select evidence and context

The reporter deliberately selects individual events, attachments, decrypted
file scans, call facts, and bounded surrounding context. The client shows:

- exact plaintext and fields being shared;
- whether sender/device/event authenticity can be checked and what it does not
  prove about intent or truth;
- room/community, policy, and event scope without introducing a permanent
  globally linkable transcript;
- reporter identity disclosure or protected/pseudonymous mode and its limits;
- recipient operator, case purpose, access roles, retention/review period, and
  appeal/evidence-access behavior; and
- any external destination or lawful-response workflow.

Metadata-limited signals stay separate from plaintext evidence. A storage host,
carrier, homeserver, relay, or market validator does not gain a content key to
process a report.

### 3. Bind provenance and submit

The future evidence package binds selected events and attachments, room-scoped
sender/device authentication, policy/version, reporter authorization, selected
context boundaries, creation time, and destination. It avoids a portable public
signature or universal content hash that would link unrelated rooms or copies.
Submission is encrypted to the named response role, bounded in size, replay-
safe, acknowledged, and retained under the disclosed case policy.

Authenticity means the selected bytes came from an authenticated event under
the named room/device state. It does not prove that a quoted claim is factual,
that context is complete, or that the reporter is unbiased. Moderators must be
able to request additional user-authorized context rather than silently read
the room.

### 4. Triage and decide

The moderator queue supports bulk triage, related-report clustering, coordinated
report detection, raid grouping, assignment, protected notes, internal
discussion, bounded search, and conflict declarations. Every outcome records:

- reporter-visible status and a configured service target, not a fabricated
  guarantee;
- reason code, exact policy/rule version, decision time, responsible role, and
  automation involvement;
- evidence considered, known omissions, effective authority, affected scope,
  duration/expiry, and downstream actions;
- notice to the affected person unless a documented narrow safety or legal
  reason delays it;
- reversal/rollback behavior, appeal route and deadline; and
- preservation, export/access, and deletion consequences.

Outcomes include no action, request for context, label/warning, slow mode,
quarantine, scope-limited content action, integration suspension, temporary
membership/account restriction, kick/ban, federation policy change, and a
route to the correct operator/legal workflow. A room moderator cannot order an
independent storage host or external platform to erase data it does not control.

### 5. Appeal and close

An appeal goes to a role that was not the sole original decision-maker where
the deployment can provide one. It includes the decision record, policy version,
user's statement, accessible evidence or an explanation of lawful/safety
limits, conflict disclosures, and status. Reversal restores eligible state and
emits an auditable correction/advisory update; it does not promise recovery of
expired remote data or undo copies already made.

Case closure applies the declared retention or valid preservation workflow and
reports what was deleted, retained, de-identified, or remains remotely unknown.

## Automation boundaries

Automation may act on separately published content, metadata-limited abuse
signals, on-device analysis, explicit report evidence, or a narrowly authorized
decrypting endpoint. It may label, prioritize, rate-limit, throttle, quarantine,
or trigger a short immediate containment subject to prompt human review.

Automation must not:

- receive undisclosed native-room plaintext or a universal room/content key;
- expand its permissions based on room text, a prompt, a webhook, a registry
  update, or another bot;
- turn shared-network IP rate limits into irreversible identity punishment;
- interpret report count, classifier score, token wealth, node count, or
  federation advice as conclusive independent evidence;
- permanently delete an identity/community without contextual human review,
  except that a narrowly scoped immediate containment may run pending prompt
  review; or
- earn capacity credit or validator pay for creating, replaying, or inflating
  moderation work.

All bot actions are attributable, bounded, reversible where possible, and
reviewable. AI-assisted moderation treats all room/report text as untrusted
data; tools remain capability-bound, secrets stay behind a broker, retrieved
text cannot expand permissions, and external-model disclosure is explicit.

## Signed inter-server advisories

An advisory contains the issuer, category, affected capability/scope, bounded
evidence reference, confidence, policy/rule version, creation and expiry,
recommended action, contact, correction/revocation status, and appeal route.
Private content is not embedded by default. An evidence capability discloses
only what the recipient deliberately requests and is authorized to receive.

Each operator maintains its own issuer trust and category policy. Trust
weighting considers declared/observed correlated operator domains and does not
make one key or one server one independent vote. Operators may ignore, warn,
quarantine, or act locally; the software never silently imports a universal
blocklist. Expired or revoked advisories stop influencing new decisions but
remain in the bounded audit/appeal record where required.

Compromise and correction workflows include signing-key rotation, revocation,
false-advisory notice, affected-decision review, and appeal/reversal propagation.

## Transparency and moderator protection

Transparency reports should publish process quality without exposing reporters,
private evidence, small-group identities, exact rare-resource relationships, or
security-sensitive thresholds. Depending on cohort size, metrics may include:

- reports received by category and scope;
- time to acknowledgment, first review, decision and appeal;
- outcome, no-action, automation-assistance, reversal and expiry counts;
- advisory sources trusted/ignored and corrections processed;
- federation allow/grey/deny changes;
- compromised bot/integration, spam/raid, relay, storage, work, and market-abuse
  incidents; and
- evidence access, preservation and deletion outcomes in aggregate.

Suppress or coarsen small cells and rare combinations rather than claiming that
removing names makes them anonymous. Publish methodology and policy changes so
operators cannot manipulate the apparent outcome by reclassifying cases.

Moderator tooling needs least-privilege queues, protected identities, evidence
blurring, opt-in reveal, safe media handling, workload/shift limits, conflict
recusal, access audit, peer support, and trauma-aware defaults. Volunteer status
does not justify broad content access or indefinite evidence retention.

## Spam, raid, phishing, and integration abuse

Use layered controls that remain useful without plaintext scanning:

- identity/device/session and scope-specific rate, connection, fanout, byte,
  event and proof-work limits, with care for CGN/shared networks;
- invite codes permanently bound to the signed community identity, expiry and
  one-use/usage bounds so an old code cannot be recycled for phishing;
- new-account probation, slow mode, raid mode, message requests and operator-
  selectable federation allow/grey/deny policy;
- proof-of-work only as optional abuse friction, never currency, universal
  identity, contribution proof, validator election, or a requirement for
  protected safety/control access;
- coordinated-report detection and clustering without treating reports from
  many Sybil identities as independent truth;
- short-lived token-bound sessions where appropriate, action previews, one-
  click revocation, webhook signature/replay checks, SSRF-safe egress, payload
  limits and `allowed_mentions = none` by default;
- signed/provenanced extension packages, version pinning, permission diff and
  re-consent, registry compromise handling, rollback and egress caps; and
- community emergency mode that protects control, key, text and safety lanes
  while shedding optional bulk, media, cache and compute work in declared order.

## Cooperative-capacity and network abuse

Encrypted infrastructure cannot inspect native content and therefore enforces
abuse policy through scoped capabilities, quotas, reservations, rate limits,
expiry, evidence, refusal, and local deletion authority.

### Storage, mailbox, cache, and repair

- Unknown senders receive only a bounded receiver-authorized message-request
  path; they cannot amplify it into attachments, fanout, repair or renewal.
- One provider holds at most one counted shard per stripe/failure domain under
  the selected profile. Sybil and independence signals are heuristics, not
  identity or moderation reputation.
- Audits use committed unpredictable challenges and canonical attempt records.
  A correlated network/auditor outage is probationary, not conclusive slash
  evidence.
- Slash decisions bind one conclusive evidence lineage, conflict-filtered
  quorum, bounded attributable exposure, notice, repair funding and appeal. The
  accuser receives no bounty; a slash does not delete user data or ban identity.
- A repair steward has exact cumulative read/write/egress/CPU and replacement-
  domain authority; it cannot delete, overwrite, broaden policy, or route paid
  repair to itself/a correlated provider without independent authorization.
- Ciphertext deny-lists can block one encoding but are bypassable by
  re-encryption and must not be marketed as global content removal.

### Relay and bandwidth

- A relay reservation binds destination capability, lane, duration, bytes,
  bitrate, hop and amplification ceilings. A relay cannot dial arbitrary
  Internet targets or act as a general exit/open proxy.
- Claimed bandwidth and idle offers earn nothing. Fresh independently observed
  useful delivery is required before positive selection or settlement.
- Validate source addresses before expensive work and enforce anti-amplification,
  connection, queue, destination/port, DDoS, egress-attribution, complaint,
  pause and kill-switch controls.
- Local path health is not portable reputation, social status, validator
  weight, or evidence of unique operators.

### Compute, verification, and future market

- Only signed, independently allowlisted fixed runners and non-executable input
  classes are eligible for research. Hostile external/arbitrary jobs and private
  AI training/fine-tuning are prohibited by the workload-safety moratorium.
- Requester/provider/scheduler/beneficiary/accuser conflicts cannot supply
  required verifier independence. Offers, benchmarks, idle time, duplicate or
  self-funded work, and inconclusive output earn zero.
- Work reserves CPU/GPU/RAM/VRAM/disk/egress/power/process limits through the
  same installation root as other roles. Pause/drain must actually stop or
  checkpoint accepted work under the declared consequence.
- Future settlement rejects double spend, duplicate compensation, circular
  subsidy, wash trading, fake locks, bid spam, proof-cost inflation, beneficiary
  substitution and validator capture under its named quorum assumptions.
  Service tax makes self-trading lose value, but does not by itself prove work
  or identify collusion.
- Token/provider/validator wealth confers no moderation, identity, placement-
  independence or governance power. A capacity federation can freeze a member
  or market service under its signed policy, but cannot censor room membership
  or native communication.

## Deletion, retention, and preservation

Moderation actions use the same authorization-scoped deletion states as
[`PRIVACY.md`](PRIVACY.md). A personal hide/delete does not retract shared
history. A room-authorized action cannot erase a hostile recipient. A homeserver
can stop local delivery and remove controlled data but cannot prove remote
erasure. Defederation does not rewrite signed local history.

A valid preservation requirement applies only to the responding operator's
controlled copy. Preserved evidence is segregated, encrypted, narrowly
authorized, reviewed and expired under the applicable workflow; it is marked
preserved, never erased. Preservation does not create a universal decryption
key or authorize collection from roles that do not possess the data.

## Current implementation boundary

The current repository contains no moderation UI, authorization evaluator,
report package, queue, case store, advisory protocol, transparency system,
content scanner, federation policy engine, or legal-response integration.

Some M0 crates exercise adjacent safeguards:

- bounded carrier claims and retained-state quotas;
- one-use storage-match evidence, bounded slash/appeal state, and physical
  byte/time ceilings;
- relay offer/reservation/outcome accounting and fixed-runner verifier conflict
  rules; and
- valueless economics/recycling one-use and conservation fixtures.

These are local accounting/security foundations, not evidence of a fair
moderation decision, real abuse detection, independent identity, actual network
enforcement, production slashing, or a shielded market.

## Moratoria

The **crypto-economic moratorium** prohibits live/value-bearing wallets,
rewards, validator networks, auctions, markets, bridges, cash paths and
slashing contracts. The **workload-safety moratorium** independently prohibits
external anonymous job intake, requester-supplied/arbitrary code, private AI
work, and training/fine-tuning. Synthetic local fixtures and specifications are
not exemptions. A later ADR must lift each named capability after its threat,
privacy, abuse, appeal and independent-review gates pass.

## Verification gates

Before moderation is called supported, tests must demonstrate:

1. personal block/mute/filter/message-request/file-safety controls work locally
   and do not mutate another user's or room's state;
2. authorization vectors cover default deny, composition/precedence, room
   overrides, bot restrictions, actual explanation traces, last-owner safety,
   dry-run, diff, audit and rollback;
3. opening a report sends nothing; submission contains only previewed evidence
   and bounded context, preserves scoped provenance, encrypts to the named role,
   and supports acknowledgment, retention, evidence access and appeal;
4. malicious reporters, report floods, coordinated Sybils, classifier errors,
   bot compromise, advisory forgery/replay/correlation and moderator conflicts
   cannot create an unreviewed irreversible ban;
5. notices, policy versions, automation disclosure, duration, affected scope,
   export during suspension, appeal, reversal, expiry and transparency metrics
   remain consistent through crash, retry and policy change;
6. spam/raid/file/webhook/SSRF/parser/remote-content/resource-exhaustion tests
   preserve protected control, safety and text while shedding optional work;
7. relay, mailbox, storage, repair, audit/slash, compute and future-market abuse
   fixtures stay within capabilities, physical limits, conflict rules and
   appeal paths without decrypting native content; and
8. independent trust-and-safety, security, privacy, accessibility and operator-
   workflow review completes before a production moderation claim.
