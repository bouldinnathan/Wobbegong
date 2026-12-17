# ADR 0018: Private-alpha milestones and test scope

- Status: accepted
- Date: 2026-10-18
- Decision authority: interim repository owner
- Scope: private-alpha work order, audience, test environments and user requirements
- Related: [ADR 0017](0017-private-testing-and-deferred-public-licensing.md),
  [ADR 0004](0004-platform-delivery-order.md),
  [ADR 0012](0012-default-deny-authorization-and-recovery.md),
  [ADR 0013](0013-linux-desktop-client-and-ffi-strategy.md)

## Context and owner direction

The owner wants a useful private build soon and has identified accounts and text
DMs as the first usable feature set. Static images, GIFs, video playback and
playable link embeds follow. Communities, voice/video calls and screen sharing
remain in the full goal. Available initial hardware is disposable SSH-accessible
VM/LXC guests with virtual networking, not physical-device testing equipment.

The 2026-10-18 discussion also sets pseudonymous identity, local/friend/untrusted
storage progression, responsive and themeable UI, modest idle resource use,
backup before human reliance, and the accepted private licensing stage. The
owner authorized setting up the repository to follow this modified plan.

## Decision

Adopt [PRIVATE_ALPHA_PLAN.md](../PRIVATE_ALPHA_PLAN.md) as the current execution
and acceptance overlay. Use A1-A9 for private feature milestones and S0-S2 for
the isolated storage track. Preserve older roadmap/program labels as broader
milestones and historical evidence rather than redefining them as completed.

- A1 proves accounts and encrypted text DMs between independent disposable
  guests, including encrypted storage, add/delete, invitation/key confirmation,
  actual receive/ACK, restart, refusal and cleanup. Its data is disposable.
- A2 admits a small human group only after A1, a working encrypted backup/restore
  flow, applicable security/admission review and explicit per-build permissions.
  The new backup requirement is a prerequisite to design and verify, not an
  approved new recovery format, password fallback or authority. Any departure
  from ADR 0012 needs a separately reviewed successor decision before enablement.
- Follow the agreed media order: static images, GIFs, uploaded video playback,
  then link embeds. Communities, calls and screen sharing follow their own gates.
- Test Debian, Ubuntu, Arch and Manjaro as guests become available, recording
  exact versions and contexts. Keep platform-specific behavior behind modules.
  VM-only evidence is sufficient to assess a VM-scoped milestone; physical,
  displayed accessibility, media-device and release requirements keep their scope.
- Keep identities pseudonymous. Invites confirm account keys and require no
  real-world name, email, phone or government ID. Private tester authorization
  and product contact verification are distinct.
- Storage advances local, invited friends, then untrusted parties. Encrypt at
  the endpoint before transfer and withhold content keys from storage providers.
  Design scoped lease expiry/grace and authorized cleanup without treating zero
  contribution or inactivity as authority to delete a human account.
- Prefer prompt UI feedback, background work, truthful separate receipts,
  low steady resource use and a modular theme surface. A sub-1-GB application
  package is an aspiration; thresholds and comparative results need measurements.
- Treat the roughly one-week aspiration as a reason to narrow active work, not
  a promise, a deadline change or a waiver. No paid review/hosting budget is assumed.

## Relationship to accepted boundaries

This supersedes the earlier execution priority that treated the full internal
DM/recovery/framework-selection phase as one undivided first checkpoint. A1 is
a narrower controlled test milestone; it is not P3 acceptance, a selected product
framework, or a supported encrypted release. Existing GTK experiments may provide
their scoped evidence while ADR 0013's full comparison remains required.

No cryptographic suite, wire format, authorization rule, pool size, clock or
deadline changes here. Production remote sending stays disabled until reviewed
endpoint and path encryption exists. No fixture or invitation becomes production
authority. The local plaintext API stays on numeric IPv4 loopback. The platform
delivery order and all independent review/release gates remain in force.

The master goal stays intact. Storage/contribution remains optional and isolated;
economics and compute do not enter the messaging dependency graph. No license,
network, production, physical-device or human-test capability is admitted merely
by accepting this plan.

## Alternatives and consequences

Building all communities/media/mesh features before the first DM demonstration
would delay useful feedback. Declaring a full reference-client release from VM
tests would overstate their scope. Relaxing current checks to meet a week target
would hide the actual failures. The selected plan instead uses explicit feature
checkpoints with independent acceptance and retains the broader product roadmap.

Remaining work includes the existing selected draft/send failures, reviewed
backup semantics, exact guest matrix/allocations, measurements, independent review,
future storage lease periods and later feature designs. Their technical choices
are not inferred from an accepted work order.

## Verification and moratoria

Verify links, ADR index, planning consistency and unchanged machine ledgers.
Runtime acceptance still requires the actual milestone evidence in the plan.
The crypto-economic and workload-safety moratoria remain active and independent;
this decision lifts neither and adds no contribution/compute production path.
