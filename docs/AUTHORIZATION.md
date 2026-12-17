# Authorization

## Status and scope

This document is a proposed target specification for Wobbegong authorization.
It defines how a future implementation should decide who may do what, to which
resource, under which authority, and how that decision can be explained. Its
precedence, last-owner, and break-glass choices remain subject to a dedicated
ADR; this prose does not silently accept them. The reviewable decision record is
[`ADR 0012`](adrs/0012-default-deny-authorization-and-recovery.md).

It is not a description of a working authorization service. The repository
currently has no user or device identity service, room membership store, policy
evaluator, authorization API, authorization UI, or federated authorization
implementation. Existing proof-verifier hooks, one-use identifiers, accounting
types, and funding-finality types are narrow library foundations. They do not
grant room, server, moderation, storage, bandwidth, compute, or administrative
authority.

The words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** describe proposed
requirements for a future implementation, not current executable behavior or
an accepted architecture decision.

Two independent moratoria apply to every rule in this document:

- The crypto-economic moratorium forbids live or value-bearing credits, wallets,
  validator networks, rewards, auctions, economic slashing contracts or bond
  slashing, bridges, cash conversion, public markets, and custom production
  cryptography until its separate gates are lifted. It does not prohibit the
  valueless, nontransferable personal storage-match failure deduction and appeal
  state machine described in proposed ADR 0005; that state is not a token,
  market, or bond-slashing path.
- The workload-safety moratorium forbids external anonymous job intake,
  requester-supplied or arbitrary code, private-AI execution, training, and
  fine-tuning. Only local synthetic or narrowly reviewed fixed-runner fixtures
  are permitted while that moratorium remains.

An authorization policy cannot waive either moratorium. Lifting one does not
lift the other.

## Security invariants

Every enforcement point MUST use the same versioned authorization semantics.
The evaluator MUST default to deny when a request is absent, malformed,
ambiguous, unsupported, stale, or not explicitly granted.

Authorization MUST be distinct from authentication, encryption, transport, and
accounting. None of the following alone grants authority:

- possession of ciphertext, a content key, a transport session, or an object URL;
- delivery by a carrier, relay, mailbox, connector, or federation peer;
- room discovery, community membership, or prior access;
- storage, bandwidth, or compute contribution;
- a future credit balance, bid, receipt, proof, or settlement record;
- installation of a bot, importer, extension, or integration; or
- an operator's access to infrastructure.

Every decision MUST bind an authenticated principal, device, session, action,
resource, scope, policy generation, authority domain, and relevant request
context. Enforcement MUST occur at each boundary that can cause an effect; a UI
check is never sufficient by itself.

Unknown critical policy fields, actions, resource kinds, authority types, or
constraint semantics MUST fail closed. Policy evaluation MUST be deterministic
for the same canonical input and policy snapshot.

## Canonical vocabulary

The vocabulary below MUST be represented in a versioned, machine-readable
schema. Implementations MAY add resource and action types, but cannot silently
reinterpret existing ones.

### Principal kinds

| Kind | Meaning | Required boundary |
| --- | --- | --- |
| `user` | Portable human-controlled identity | Identity proof plus active membership |
| `device` | Credential delegated by a user identity | Device key, epoch, status, and user binding |
| `session` | Short-lived interaction context | Device binding, audience, expiry, and revocation state |
| `service` | Non-interactive workload identity | Exact service purpose and deployment authority |
| `bot` | Visible room-facing automation identity | Manifest, installation, room, and invocation grants |
| `importer` | One-way or staged data-ingestion identity | Source, object set, destination, and lifetime |
| `connector` | Protocol adapter or webhook identity | Direction, peer, message class, and kill switch |
| `carrier` | Ciphertext transport identity | Route and resource bounds, never semantic room authority |
| `federation_peer` | Remote administrative domain | Signed domain assertion and accepted trust policy |
| `operator` | Infrastructure or legal operations identity | Named operational role and separately audited access |
| `recovery` | Offline break-glass identity | Declared recovery admission path, threshold or explicitly labeled escrow where configured, and one-use scope |

A principal kind is not a role. A request MAY carry several authenticated
principal relationships, such as a user, device, and session, but the evaluator
MUST verify their binding rather than unioning unrelated authority.

### Resource kinds

At minimum, the schema MUST distinguish:

- identity, device, session, recovery credential, and contact relationship;
- community, room, subspace, thread, event, attachment, history, and invite;
- call, media session, recording, transcript, and live-presence state;
- membership, role, policy, policy generation, and administrative setting;
- report, moderation case, appeal, advisory, and evidence object;
- bot, extension, integration, webhook, importer, export, and publication;
- homeserver, carrier route, mailbox, relay, blob, and federation link;
- capacity offer, reservation, work fixture, evidence, and accounting record; and
- any future market, credit, settlement, validator, or bridge object, which
  remains disabled by the crypto-economic moratorium.

Resource identifiers MUST be typed, canonical, tenant-bound, and domain
separated. A raw string, filename, URL, database key, or storage address MUST NOT
be treated as an authorization scope.

### Actions

The initial action registry MUST distinguish at least:

`discover`, `list`, `read`, `read_history`, `create`, `update`, `delete`,
`retract`, `publish`, `invite`, `join`, `leave`, `send`, `route`, `grant`,
`revoke`, `delegate`, `ban`, `moderate`, `report`, `appeal`, `install`,
`configure`, `invoke`, `import`, `export`, `allocate`, `reserve`, `execute`,
`audit`, `administer`, and `break_glass`.

Broad actions MUST expand to a reviewed list of concrete actions before
evaluation. An `administer` grant MUST NOT mean every present and future action.
New sensitive actions MUST default to deny under old policies.

### Scope and constraints

A scope MUST identify an exact resource or an explicit ancestry selector, the
issuing authority domain, and the policy generation. It MAY also constrain:

- community, room, thread, lane, workload class, or federation peer;
- recipient, destination, source, direction, or network path;
- fields, event types, data classification, or plaintext access;
- count, bytes, rate, CPU, memory, duration, storage, or concurrency;
- start, expiry, lease generation, or one-use nonce;
- device posture, supported protocol version, or required reauthentication; and
- local-only, direct-only, federated, relay, or offline behavior.

Constraints always narrow authority. Missing units, open-ended ranges, negative
limits, integer overflow, and unsupported selectors MUST deny the request.
Unbounded wildcards are prohibited. A bounded wildcard MUST name its resource
kind, ancestry root, action set, authority, and maximum lifetime.

## Roles and role composition

Roles are understandable policy bundles, not magic branches in application
code. The baseline user-facing roles are:

- **Owner**: governance and recovery administration, subject to the last-owner
  invariant and separation-of-duty rules.
- **Admin**: delegated configuration and membership administration without
  ownership transfer or unrestricted recovery authority.
- **Moderator**: content and conduct workflows with no infrastructure,
  cryptographic, export, or economic authority by implication.
- **Member**: ordinary participation explicitly granted by room policy.
- **Guest**: narrowly scoped, time-bounded participation and history access.
- **Bot**: manifest-defined automation with no ambient member privileges.

Custom roles MAY be defined from registered actions and scopes. Their names MUST
NOT carry implicit authority.

A principal may hold multiple roles. Composition MUST be order-independent:

1. Collect applicable grant paths from every active role.
2. Apply mandatory policy ceilings and explicit denies.
3. Evaluate each remaining grant path with its constraints.
4. Allow only if at least one path fully satisfies the request.
5. Return the constraints of the selected path intersected with every mandatory
   inherited, device, session, and service constraint.

Permissions from different incomplete paths MUST NOT be spliced together. For
example, a role that permits reading a room and a separate role that permits
exporting a different room do not combine into export authority for the first
room. An explicit applicable deny excludes the denied action even when another
role grants it.

Services combining operational roles inherit the union of the data handled by
those roles, but not an automatic union of human administrative permissions.
Forbidden role combinations and two-person actions MUST be expressible in the
policy schema.

## Policy inheritance and room overrides

Policy is evaluated along an explicit chain, such as deployment baseline,
community, room, and child resource. There is no ambient global membership.
Each policy object MUST identify its parent generation and which rules are:

- **mandatory**: descendants may only narrow them;
- **default**: descendants inherit them unless explicitly replaced;
- **delegable**: a named child authority may grant a bounded subset; or
- **local**: applicable only at the policy's exact resource.

Room overrides are permitted only through an explicit, bounded delegation. A
child policy MAY narrow a parent grant. It MAY replace an inherited default only
when the parent marks that exact action and resource class overridable. It MUST
NOT override a mandatory deny, a delegation ceiling, the last-owner invariant,
either moratorium, or a cryptographic custody boundary.

Policy generations are immutable. A mutation creates a new generation with a
compare-and-swap parent reference. Missing parents, divergent ancestry,
unrecognized critical rules, or a policy fork MUST deny affected privileged
actions until reconciliation.

## Grant, deny, and precedence rules

Each rule MUST contain a stable rule identifier, effect (`grant` or `deny`),
principal selector, action set, resource selector, constraints, issuing
authority, delegation provenance, policy generation, and validity interval.

The evaluator MUST apply this precedence in order:

1. **System invariants.** Moratoria, protocol hard bounds, cryptographic custody,
   tenant isolation, and the atomic last-owner invariant cannot be overridden.
2. **Authority validation.** A rule issued outside its delegation ceiling is
   invalid and cannot grant or deny authority in another domain.
3. **Mandatory inherited rules.** Applicable mandatory denies win; mandatory
   grants remain limited by all mandatory constraints.
4. **Most-specific policy layer.** Exact resource rules precede room rules, which
   precede community and deployment defaults. At one layer, deny wins over grant.
5. **Overrides.** A local grant can replace an inherited deny only when that deny
   is explicitly a replaceable default and the issuer has the exact delegated
   action. Otherwise the inherited deny wins. A local deny always narrows
   inherited grants.
6. **Role composition and constraints.** Apply the role algorithm above;
   constraints intersect and never widen.
7. **Default deny.** If no complete, valid grant path remains, deny.

No rule may grant its issuer the power to expand its own delegation ceiling.
Revocation, expiry, policy replacement, membership removal, and device
revocation take effect before new grants at the same logical generation.

## Bots, services, importers, and connectors

Non-human principals MUST be visibly distinguishable from users and MUST use
separate credentials.

### Bots and extensions

A bot MUST have a signed or otherwise authenticated manifest listing concrete
actions, event types, data classes, network destinations, retention, and resource
limits. Installation requires an authorized room grant and any required user
consent. Invocation is command- or event-scoped; installation does not provide
ambient history, content keys, membership administration, owner authority, or
access to unrelated rooms.

Manifest updates that add authority MUST produce a permission diff and require
fresh approval. Bots MUST NOT delegate authority, become the final owner, hold a
break-glass credential, or treat untrusted message content as authorization.
Sending plaintext to an external model or processor is authorization for that
service to receive plaintext and requires the corresponding explicit grant.

### Service identities

A service identity MUST be limited to one documented workload, deployment,
audience, egress policy, and lifetime. Interactive login and human role
assumption are prohibited. Credentials MUST be independently rotatable. A
service cannot own a community, approve its own scope, or convert infrastructure
access into room authority.

### Importers

An importer MUST be limited to named source objects, an exact destination,
allowed transformations, and a bounded staging lifetime. Source-system access
does not create native Wobbegong membership or authorship authority. Imported
events MUST retain provenance and MUST NOT impersonate a user or bypass normal
publication, moderation, retention, or deletion policy.

### Connectors and carriers

A connector MUST be scoped by protocol, peer, direction, message class, and
destination. Inbound webhooks require authentication, replay protection, size
limits, and an explicit mapping to a native action. A connector kill switch may
stop new traffic but MUST NOT silently delete identity, history, or audit state.

A carrier may store and forward bounded ciphertext under route policy. It has no
semantic room, membership, moderation, key-distribution, or plaintext authority.
Route metadata MUST NOT be accepted as an authorization assertion.

## Federation authority

Each administrative domain controls its local users, resources, and trust
policy. A federation peer can assert only authority delegated to that peer and
accepted locally. Assertions MUST be signed, versioned, audience-bound,
time-bounded, replay-resistant, and scoped to exact resources and actions.

A remote owner or administrator is not a local owner or administrator by
default. Receiving or storing a remote event requires validation of its author
device, session or authorization context, membership generation, event action,
and accepted federation policy. Unknown critical authorization semantics fail
closed.

Remote moderation advisories are evidence, not commands, unless local policy has
explicitly delegated a bounded action. Partitions, policy forks, expired
assertions, and conflicting membership histories MUST freeze affected privileged
mutations rather than choose the newest wall-clock timestamp.

Resource contribution and any future clearing federation are separate authority
domains. Capacity proofs, contribution history, bids, credits, or validator
status MUST NOT grant room, identity, moderation, key, or operator authority.
Consensus or public-chain availability MUST NOT sit on the interactive room
authorization hot path.

## Device and session binding

A user authorization request MUST bind through a verifiable chain from portable
identity to active device credential to current session. The evaluator MUST
check device epoch, revocation status, session audience, expiry, nonce or replay
state, requested action, and policy generation.

Sensitive actions such as ownership transfer, bulk export, device addition,
recovery changes, bot installation, legal export, or policy delegation SHOULD
require recent reauthentication and MAY require a second device or person.

Session tokens MUST be short-lived, audience-specific, and unusable as device
keys. Long-lived connections MUST stop privileged work after device, membership,
or session revocation. Offline queued actions MUST be authorized when created and
re-evaluated against current receiver policy before causing an effect; a stale
grant cannot force delivery after revocation.

Adding, replacing, or revoking devices MUST be auditable and protected against a
single compromised session. Device loss does not transfer owner status to the
server, operator, federation peer, or recovery service.

## Atomic last-owner invariant

Every community or equivalent ownership domain MUST retain at least one active
human owner identity. Bots, services, importers, connectors, operators,
federation peers, and dormant break-glass credentials do not count.

Any operation that could remove the final effective owner MUST be one atomic
transaction across membership and policy state. This includes leave, ban,
demotion, role expiry, ownership transfer, identity deletion, policy replacement,
restore, and bulk import. The transaction MUST:

1. lock or compare-and-swap the ownership and policy generation;
2. compute the post-transaction effective owner set;
3. reject the mutation if that set is empty; and
4. commit the mutation and audit record together.

Concurrent attempts to remove two remaining owners cannot both succeed. The
second conflicting commit MUST fail and be re-evaluated. UI warnings and
eventual repair are not substitutes for server-side atomic enforcement.

## Break-glass ownership and recovery

Break-glass authority is a separate recovery mechanism, not a standing Owner
role. Recovery credentials SHOULD be offline and threshold-controlled. A use
MUST name the incident, exact target, actions, approvers, expiry, and one-use
nonce. It MUST create loud notifications and an immutable audit event.

Break-glass use MAY create a short-lived recovery administration session or
restore a human owner through a reviewed workflow. It MUST NOT expose endpoint
content keys, bypass either moratorium, disable the last-owner invariant, rewrite
history, erase audit evidence, or grant open-ended federation authority. Recovery
credentials MUST be rotated or re-sealed after use.

If no valid owner or threshold recovery path can be proven, privileged mutation
MUST freeze. Operators must follow a documented recovery and dispute procedure;
they cannot infer ownership from infrastructure access, billing, a domain name,
or possession of stored ciphertext.

## Decision explanations, simulation, and audit

The evaluator MUST return a structured decision, not only a Boolean. At minimum
the decision contains:

- allow or deny, stable reason code, action, resource, and canonical request ID;
- authenticated principal, device, and session references without secret data;
- evaluated policy generations and inheritance path;
- matched grant paths, matched denies, delegation provenance, and role sources;
- applied constraints and the first unsatisfied or overriding condition;
- federation assertion references and authority domain, when applicable;
- evaluator/schema version, logical timestamp, and trace digest; and
- the system invariant that forced a denial, if any.

The user-facing “Why allowed?” or “Why denied?” view MUST be rendered from the
actual enforcement trace. It MUST NOT recompute a likely explanation later.
Secrets, content plaintext, private keys, bearer tokens, and unnecessary social
graph data must not appear in traces.

Policy simulation, “view as user/bot,” permission diffs, and pre-save checks MUST
run the same evaluator against a non-mutating snapshot. Simulations MUST be
clearly marked and cannot mint credentials or authorize effects.

Authorization audit events MUST be append-only, access-controlled, retention
bounded, and tamper-evident. High-volume successful reads MAY be aggregated only
when the retained record still supports incident reconstruction and policy
requirements. Privileged changes, denials caused by hard invariants, recovery,
delegation, export, and last-owner failures MUST retain exact trace references.

## Schemas and conformance gates

Before authorization is protocol-stable, the repository MUST contain versioned
schemas for at least:

- `AuthorizationRequest`, `AuthenticatedContext`, and `ResourceScope`;
- `Policy`, `PolicyGeneration`, `Role`, `Rule`, and `ConstraintSet`;
- `AuthorizationDecision`, `DecisionTrace`, and `AuthorizationAuditEvent`; and
- `BreakGlassRequest`, `OwnershipMutation`, and federation assertions.

Canonical encoding, domain separation, size limits, critical-field handling,
version negotiation, and redaction rules MUST be specified. Schema examples are
not conformance tests.

Golden decision vectors MUST cover positive and negative cases for default deny,
grant/deny precedence, multiple roles, constraint composition, inheritance,
authorized and unauthorized room overrides, expiry, revocation, bot and importer
isolation, federation authority, offline actions, and recovery.

Property and model tests MUST demonstrate at least:

- no request is allowed without a complete grant path;
- adding a mandatory deny or tighter constraint cannot increase authority;
- role and rule input ordering cannot change a decision;
- constraints never widen through composition or integer failure;
- tenant, room, and authority-domain isolation;
- revoked devices and sessions cannot regain access from stale state;
- concurrent ownership mutations cannot remove the last owner;
- break-glass scope and lifetime cannot expand;
- an explanation trace exactly corresponds to the enforced decision; and
- malformed, adversarial, or cyclic policy input fails closed within bounds.

Fuzzing, race tests, restart tests, policy-fork tests, and differential tests
between independent evaluator implementations SHOULD be release gates. A change
to precedence or canonical interpretation requires new vectors and a protocol
version; it is not a routine implementation detail.

## Implementation and release gates

The authorization target is not complete until there is a shared evaluator used
by every service, durable policy storage, atomic owner enforcement, device and
session revocation, federation verification, structured explanation traces,
administration and recovery UX, and the conformance suite above.

No current binary or crate should be exposed as an authorization service. Until
these gates are met, demos must remain local, synthetic, and clearly labeled as
non-authoritative.

Related specifications:

- [Architecture](ARCHITECTURE.md)
- [Protocol](PROTOCOL.md)
- [Threat model](THREAT_MODEL.md)
- [Privacy](PRIVACY.md)
- [Moderation](MODERATION.md)
- [Legal operations](LEGAL_OPERATIONS.md)
- [Operations](OPERATIONS.md)
